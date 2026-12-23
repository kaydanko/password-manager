//go:build android && cgo

package sysentropy

/*
#cgo LDFLAGS: -landroid

#include <stdint.h>
#include <string.h>
#include <android/looper.h>
#include <android/sensor.h>

// ASensorManager_getInstance is deprecated in favour of a variant that takes
// the package name, which only matters for permission-gated sensors. The
// four sensors used here need no permission.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

enum {
	PM_LOOPER_IDENT = 0x504d,
	PM_SENSOR_COUNT = 4,
	PM_EVENT_BATCH = 16,
	// type (4 bytes) + timestamp (8) + three axes (12)
	PM_RECORD_SIZE = 24,
	PM_EVENT_PERIOD_US = 20000,
};

static const int pm_sensor_types[PM_SENSOR_COUNT] = {
	ASENSOR_TYPE_ACCELEROMETER,
	ASENSOR_TYPE_GYROSCOPE,
	ASENSOR_TYPE_MAGNETIC_FIELD,
	ASENSOR_TYPE_PRESSURE,
};

// pm_sensor_count reports how many of the sensors this device has.
static int pm_sensor_count(void) {
	ASensorManager *manager = ASensorManager_getInstance();
	if (manager == NULL) {
		return 0;
	}
	int present = 0;
	for (int i = 0; i < PM_SENSOR_COUNT; i++) {
		if (ASensorManager_getDefaultSensor(manager, pm_sensor_types[i]) != NULL) {
			present++;
		}
	}
	return present;
}

// pm_sensor_burst switches the sensors on, copies the raw events that arrive
// within budget_ms into out, and switches them off again. It returns the
// number of bytes written. It must run on a thread that nothing else uses,
// because it attaches a looper to the calling thread.
static int pm_sensor_burst(uint8_t *out, int capacity, int budget_ms) {
	if (out == NULL || capacity < PM_RECORD_SIZE || budget_ms <= 0) {
		return 0;
	}
	ASensorManager *manager = ASensorManager_getInstance();
	if (manager == NULL) {
		return 0;
	}
	ALooper *looper = ALooper_prepare(0);
	if (looper == NULL) {
		return 0;
	}
	ASensorEventQueue *queue = ASensorManager_createEventQueue(
		manager, looper, PM_LOOPER_IDENT, NULL, NULL);
	if (queue == NULL) {
		return 0;
	}

	const ASensor *enabled[PM_SENSOR_COUNT];
	int enabled_count = 0;
	for (int i = 0; i < PM_SENSOR_COUNT; i++) {
		const ASensor *sensor =
			ASensorManager_getDefaultSensor(manager, pm_sensor_types[i]);
		if (sensor == NULL) {
			continue;
		}
		if (ASensorEventQueue_enableSensor(queue, sensor) < 0) {
			continue;
		}
		ASensorEventQueue_setEventRate(queue, sensor, PM_EVENT_PERIOD_US);
		enabled[enabled_count++] = sensor;
	}

	int written = 0;
	if (enabled_count > 0) {
		const int rounds = 4;
		for (int round = 0; round < rounds; round++) {
			ALooper_pollOnce(budget_ms / rounds, NULL, NULL, NULL);

			ASensorEvent events[PM_EVENT_BATCH];
			ssize_t count;
			while ((count = ASensorEventQueue_getEvents(
						queue, events, PM_EVENT_BATCH)) > 0) {
				for (ssize_t i = 0; i < count; i++) {
					if (written + PM_RECORD_SIZE > capacity) {
						break;
					}
					memcpy(out + written, &events[i].type, 4);
					memcpy(out + written + 4, &events[i].timestamp, 8);
					memcpy(out + written + 12, events[i].data, 12);
					written += PM_RECORD_SIZE;
				}
			}
		}
	}

	for (int i = 0; i < enabled_count; i++) {
		ASensorEventQueue_disableSensor(queue, enabled[i]);
	}
	ASensorManager_destroyEventQueue(manager, queue);
	return written;
}
*/
import "C"

import (
	"runtime"
	"unsafe"
)

const (
	// motionBudgetMilliseconds is how long one burst listens. The sensors
	// are switched off between bursts, so they cost no battery while idle.
	motionBudgetMilliseconds = 80
	motionBufferSize         = 24 * 64
)

// motionSource reads the accelerometer, gyroscope, magnetometer, and
// barometer through the NDK. None of them needs a runtime permission.
type motionSource struct{}

func (motionSource) Name() string { return "android-motion-sensors" }

func (motionSource) Sample(dst []byte) []byte {
	readings := make(chan []byte, 1)
	go func() {
		// The burst attaches an ALooper to its thread. Locking the thread
		// and never unlocking it makes the Go runtime discard the thread
		// when this goroutine returns, so the looper cannot leak into a
		// thread that later runs unrelated Go code.
		runtime.LockOSThread()

		buffer := make([]byte, motionBufferSize)
		written := C.pm_sensor_burst(
			(*C.uint8_t)(unsafe.Pointer(&buffer[0])),
			C.int(len(buffer)),
			C.int(motionBudgetMilliseconds),
		)
		if written < 0 || int(written) > len(buffer) {
			written = 0
		}
		readings <- buffer[:written]
	}()
	return append(dst, <-readings...)
}

func motionSources() []Source {
	if C.pm_sensor_count() == 0 {
		return nil
	}
	return []Source{motionSource{}}
}
