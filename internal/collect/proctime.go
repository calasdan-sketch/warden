package collect

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// procStartTimeNs returns the process start time as Unix nanoseconds, or 0
// when it cannot be determined (non-Linux, /proc unavailable, zombie).
// It is recorded in the pidfile at spawn and re-checked before any kill
// signal, so a recycled PID can never be mistaken for the supervised child.
func procStartTimeNs(pid int) int64 {
	if runtime.GOOS != "linux" || pid <= 0 {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// comm may contain spaces/parens: starttime is field 22 after the last ')'.
	s := string(b)
	i := strings.LastIndex(s, ")")
	if i < 0 {
		return 0
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 21 { // field 22 overall, minus comm+state offset
		return 0
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	boot := bootTimeNs()
	if boot == 0 {
		return 0
	}
	// The tick rate only needs to be consistent between the two reads being
	// compared (record at spawn vs. check at kill); 100 Hz is the Linux
	// default and any constant preserves equality.
	return boot + int64(ticks)*1e9/100
}

func bootTimeNs() int64 {
	// /proc/stat btime: seconds since epoch at boot.
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "btime ") {
			sec, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
			if err != nil {
				return 0
			}
			return sec * 1e9
		}
	}
	return 0
}

// pidAliveForRun reports whether the process recorded in runID's pidfile is
// plausibly still the supervised child: the PID exists AND (on Linux) its
// start time matches the pidfile. A recycled PID fails the start-time check.
func pidAliveForRun(dataDir, runID string) bool {
	pf, err := ReadPidFile(dataDir, runID)
	if err != nil || pf.PID <= 0 {
		return false
	}
	if err := syscall.Kill(pf.PID, 0); err != nil {
		return false
	}
	if pf.StartedAtNs != 0 {
		if now := procStartTimeNs(pf.PID); now != 0 && now != pf.StartedAtNs {
			return false // PID recycled: not our child
		}
	}
	return true
}

// PidAliveForRun is the exported liveness check used by the reconciler and
// kill paths.
func PidAliveForRun(dataDir, runID string) bool { return pidAliveForRun(dataDir, runID) }

// PgidHasRunningMember reports whether any process in the given process
// group is actually running — as opposed to a lingering ZOMBIE, which a
// bare kill(-pgid, 0) == nil check cannot tell apart from a live process.
//
// A zombie member of the kill target's process group is a near-guaranteed
// outcome of wrapping a shell command (`sh -c "<cmd>"`): on several common
// /bin/sh implementations (seen under dash/Debian), the shell forks a real
// child rather than exec-replacing itself for anything beyond the single
// simplest case. If the shell is the one that receives (or reacts to) the
// kill signal first and exits, its child is reparented to warden's own
// process — and warden only ever calls wait() on the ONE child it directly
// spawned (the shell), never on a grandchild whose PID it never learned.
// When warden itself runs as a container's PID 1 with no init/subreaper —
// a completely ordinary way to run `warden wrap -- <agent cmd>` inside an
// agent sandbox, which is warden's own primary deployment shape — that
// grandchild is never reaped and becomes a PERMANENT zombie: still
// formally "in" the process group forever, as far as the kernel's group
// membership is concerned, even though it holds no CPU, does no work, and
// will never run again. Without this check, a kill of such a run spins for
// the full SIGTERM-grace-plus-SIGKILL-wait timeout and then wrongly reports
// the process group as still present — not because anything is actually
// stuck, but because nothing ever reaped a corpse that was never going to
// be reaped. Found by stress-testing the kill paths under a container
// runtime with no init process (warden's exact production situation).
//
// On Linux this inspects /proc directly so a zombie is correctly treated
// as not-running. If /proc can't be read (non-Linux, permission, or any
// read failure) it falls back to the coarser kill(-pgid, 0) existence
// check — fail closed (assume alive) rather than risk ever declaring a
// genuinely live process group dead.
func PgidHasRunningMember(pgid int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return syscall.Kill(-pgid, 0) == nil
	}
	for _, e := range entries {
		pid, convErr := strconv.Atoi(e.Name())
		if convErr != nil {
			continue // not a pid directory (self, cpuinfo, ...)
		}
		b, readErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if readErr != nil {
			continue // raced away between readdir and read: fine, skip it
		}
		s := string(b)
		i := strings.LastIndex(s, ")")
		if i < 0 {
			continue
		}
		// Fields after the last ')': 1=state, 2=ppid, 3=pgrp, ...
		fields := strings.Fields(s[i+1:])
		if len(fields) < 3 {
			continue
		}
		pgrp, convErr := strconv.Atoi(fields[2])
		if convErr != nil || pgrp != pgid {
			continue
		}
		if fields[0] != "Z" {
			return true // a real, running member is still here
		}
		// a zombie member: not running, doesn't count as "alive"
	}
	return false
}
