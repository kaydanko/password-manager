package sysentropy

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// maxSysctlBytes bounds one sysctl value. Every name below returns a few
// machine words; the limit only guards against a surprising kernel.
const maxSysctlBytes = 1024

// darwinSysctls are kernel counters any process may read. They describe
// load, free and compressed memory, swap, and open kernel objects, and they
// change from moment to moment. macOS exposes CPU and GPU temperature only
// through the SMC, which needs a private IOKit interface, so no temperature
// provider exists on this platform.
var darwinSysctls = []string{
	"vm.loadavg",
	"vm.swapusage",
	"vm.page_free_count",
	"vm.page_purgeable_count",
	"vm.page_speculative_count",
	"vm.page_pageable_internal_count",
	"vm.page_pageable_external_count",
	"vm.pageout_inactive_clean",
	"vm.compressor_compressed_bytes",
	"vm.compressor_bytes_used",
	"vm.memory_pressure",
	"kern.memorystatus_level",
	"kern.num_files",
	"kern.num_vnodes",
	"kern.num_tasks",
	"kern.num_threads",
	"kern.monotonicclock_usecs",
}

// sysctlSource reads a fixed set of sysctl values in the kernel's own
// binary layout.
type sysctlSource struct {
	names []string
}

func (source *sysctlSource) Name() string { return "darwin-kernel-stats" }

func (source *sysctlSource) Sample(dst []byte) []byte {
	for _, name := range source.names {
		dst = append(dst, readSysctl(name)...)
	}
	return dst
}

func readSysctl(name string) []byte {
	value, err := unix.SysctlRaw(name)
	if err != nil || len(value) > maxSysctlBytes {
		return nil
	}
	return value
}

// rusageSource reports this process's own scheduler and paging counters.
type rusageSource struct{}

func (rusageSource) Name() string { return "process-usage" }

func (rusageSource) Sample(dst []byte) []byte {
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		return dst
	}
	for _, value := range [...]int64{
		usage.Utime.Sec,
		int64(usage.Utime.Usec),
		usage.Stime.Sec,
		int64(usage.Stime.Usec),
		usage.Maxrss,
		usage.Minflt,
		usage.Majflt,
		usage.Inblock,
		usage.Oublock,
		usage.Nvcsw,
		usage.Nivcsw,
	} {
		dst = binary.LittleEndian.AppendUint64(dst, uint64(value)) //nolint:gosec // bit pattern is hashed
	}
	return dst
}

func platformSources() []Source {
	var sources []Source

	// Keep only the names this kernel version and sandbox answer.
	var names []string
	for _, name := range darwinSysctls {
		if len(readSysctl(name)) > 0 {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		sources = append(sources, &sysctlSource{names: names})
	}

	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		sources = append(sources, rusageSource{})
	}
	return sources
}
