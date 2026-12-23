package sysentropy

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The calls below need no privileges. Windows reports CPU and GPU
// temperature only through WMI or vendor drivers, which need administrator
// rights or a COM runtime, so no temperature provider exists here.
var (
	kernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx    = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes          = kernel32.NewProc("GetSystemTimes")
	procQueryPerformanceCounter = kernel32.NewProc("QueryPerformanceCounter")
	procGetPerformanceInfo      = kernel32.NewProc("K32GetPerformanceInfo")
	procGetProcessIoCounters    = kernel32.NewProc("GetProcessIoCounters")
)

// memoryStatusEx mirrors MEMORYSTATUSEX.
type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

// performanceInformation mirrors PERFORMANCE_INFORMATION.
type performanceInformation struct {
	size              uint32
	commitTotal       uintptr
	commitLimit       uintptr
	commitPeak        uintptr
	physicalTotal     uintptr
	physicalAvailable uintptr
	systemCache       uintptr
	kernelTotal       uintptr
	kernelPaged       uintptr
	kernelNonpaged    uintptr
	pageSize          uintptr
	handleCount       uint32
	processCount      uint32
	threadCount       uint32
}

// ioCounters mirrors IO_COUNTERS.
type ioCounters struct {
	readOperations  uint64
	writeOperations uint64
	otherOperations uint64
	readTransfer    uint64
	writeTransfer   uint64
	otherTransfer   uint64
}

// windowsSource reads memory, CPU-time, handle, and I/O statistics.
type windowsSource struct{}

func (windowsSource) Name() string { return "windows-system-stats" }

func (windowsSource) Sample(dst []byte) []byte {
	appendValues := func(values ...uint64) {
		for _, value := range values {
			dst = binary.LittleEndian.AppendUint64(dst, value)
		}
	}
	fileTime := func(value windows.Filetime) uint64 {
		return uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
	}

	if procQueryPerformanceCounter.Find() == nil {
		var counter int64
		if ok, _, _ := procQueryPerformanceCounter.Call(
			uintptr(unsafe.Pointer(&counter)),
		); ok != 0 {
			appendValues(uint64(counter)) //nolint:gosec // bit pattern is hashed
		}
	}

	if procGlobalMemoryStatusEx.Find() == nil {
		var status memoryStatusEx
		status.length = uint32(unsafe.Sizeof(status))
		if ok, _, _ := procGlobalMemoryStatusEx.Call(
			uintptr(unsafe.Pointer(&status)),
		); ok != 0 {
			appendValues(
				uint64(status.memoryLoad),
				status.availPhys,
				status.availPageFile,
				status.availVirtual,
			)
		}
	}

	if procGetSystemTimes.Find() == nil {
		var idle, kernel, user windows.Filetime
		if ok, _, _ := procGetSystemTimes.Call(
			uintptr(unsafe.Pointer(&idle)),
			uintptr(unsafe.Pointer(&kernel)),
			uintptr(unsafe.Pointer(&user)),
		); ok != 0 {
			appendValues(fileTime(idle), fileTime(kernel), fileTime(user))
		}
	}

	if procGetPerformanceInfo.Find() == nil {
		var info performanceInformation
		info.size = uint32(unsafe.Sizeof(info))
		if ok, _, _ := procGetPerformanceInfo.Call(
			uintptr(unsafe.Pointer(&info)),
			uintptr(info.size),
		); ok != 0 {
			appendValues(
				uint64(info.commitTotal),
				uint64(info.physicalAvailable),
				uint64(info.systemCache),
				uint64(info.kernelPaged),
				uint64(info.kernelNonpaged),
				uint64(info.handleCount),
				uint64(info.processCount),
				uint64(info.threadCount),
			)
		}
	}

	process := windows.CurrentProcess()
	var creation, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(
		process, &creation, &exit, &kernel, &user,
	) == nil {
		appendValues(fileTime(creation), fileTime(kernel), fileTime(user))
	}

	if procGetProcessIoCounters.Find() == nil {
		var counters ioCounters
		if ok, _, _ := procGetProcessIoCounters.Call(
			uintptr(process),
			uintptr(unsafe.Pointer(&counters)),
		); ok != 0 {
			appendValues(
				counters.readOperations,
				counters.writeOperations,
				counters.otherOperations,
				counters.readTransfer,
				counters.writeTransfer,
				counters.otherTransfer,
			)
		}
	}

	return dst
}

func platformSources() []Source {
	// Offer the provider only if it produces something on this system.
	if len(windowsSource{}.Sample(nil)) == 0 {
		return nil
	}
	return []Source{windowsSource{}}
}
