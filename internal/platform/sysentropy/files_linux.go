package sysentropy

import (
	"os"
	"path/filepath"
)

// This file serves Linux and Android: the android build tag implies linux.
// Android's sandbox hides most of these files from applications; whatever
// cannot be opened at startup is dropped.

const (
	// maxFileBytes bounds one read. The kernel renders these files on
	// demand, so a read is short and does not touch a disk.
	maxFileBytes = 4096
	// maxDiscoveredFiles bounds each sysfs group, so a machine with
	// hundreds of sensors cannot make a poll slow.
	maxDiscoveredFiles = 16
)

// fileSource reads a fixed set of kernel text files as they are, without
// parsing or rounding.
type fileSource struct {
	name  string
	paths []string
}

func (source *fileSource) Name() string { return source.name }

func (source *fileSource) Sample(dst []byte) []byte {
	var chunk [maxFileBytes]byte
	for _, path := range source.paths {
		dst = append(dst, readPrefix(path, chunk[:])...)
	}
	return dst
}

// readPrefix reads at most len(buffer) bytes from path, or nothing.
func readPrefix(path string, buffer []byte) []byte {
	file, err := os.Open(path) //nolint:gosec // fixed kernel paths, never user input
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()

	read, err := file.Read(buffer)
	if err != nil || read <= 0 {
		return nil
	}
	return buffer[:read]
}

// newFileSource keeps the candidates that can be read right now and returns
// nil when none can.
func newFileSource(name string, candidates []string) *fileSource {
	var (
		chunk    [maxFileBytes]byte
		readable []string
	)
	for _, path := range candidates {
		if len(readPrefix(path, chunk[:])) > 0 {
			readable = append(readable, path)
		}
	}
	if len(readable) == 0 {
		return nil
	}
	return &fileSource{name: name, paths: readable}
}

func discover(patterns ...string) []string {
	var found []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		found = append(found, matches...)
	}
	if len(found) > maxDiscoveredFiles {
		found = found[:maxDiscoveredFiles]
	}
	return found
}

func fileSources() []Source {
	groups := []struct {
		name  string
		paths []string
	}{
		{
			// Memory, scheduler, interrupt, and disk activity.
			name: "linux-kernel-stats",
			paths: []string{
				"/proc/meminfo",
				"/proc/vmstat",
				"/proc/stat",
				"/proc/loadavg",
				"/proc/uptime",
				"/proc/interrupts",
				"/proc/diskstats",
				"/proc/pressure/cpu",
				"/proc/pressure/memory",
				"/proc/pressure/io",
				"/proc/self/stat",
				"/proc/self/schedstat",
				"/proc/self/io",
			},
		},
		{
			// CPU, GPU, and board temperatures in millidegrees.
			name: "linux-thermal",
			paths: discover(
				"/sys/class/thermal/thermal_zone*/temp",
				"/sys/class/hwmon/hwmon*/temp*_input",
			),
		},
		{
			// Battery voltage, current, charge, and temperature.
			name: "linux-power",
			paths: discover(
				"/sys/class/power_supply/*/voltage_now",
				"/sys/class/power_supply/*/current_now",
				"/sys/class/power_supply/*/capacity",
				"/sys/class/power_supply/*/temp",
			),
		},
	}

	var sources []Source
	for _, group := range groups {
		if source := newFileSource(group.name, group.paths); source != nil {
			sources = append(sources, source)
		}
	}
	return sources
}

func platformSources() []Source {
	return append(fileSources(), motionSources()...)
}
