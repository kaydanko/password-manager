// JNI calls into com.syntrope.passwordmanager.biometric.Bridge.
//
// The app is debuggable, so Android runs it under CheckJNI: any JNI call made
// with an exception pending aborts the process. Every call that can throw is
// therefore followed by failed(), which clears the exception, and local
// references live in a local frame that is popped on every return path.

#include <jni.h>
#include <stdint.h>
#include <string.h>

#include "bridge_android.h"

#define BRIDGE_CLASS "com.syntrope.passwordmanager.biometric.Bridge"
#define LOCAL_FRAME 24
#define RESULT_FAILED 6
#define KEY_CAPACITY 64

static const jbyte zeros[KEY_CAPACITY] = {0};
static const jchar empty_text[1] = {0};

static int failed(JNIEnv *env) {
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		return 1;
	}
	return 0;
}

// Loads Bridge through the Activity's class loader. FindClass on a thread
// that native code attached searches the system class loader, which cannot
// see the APK's classes2.dex.
static jclass bridge_class(JNIEnv *env, jobject ctx) {
	if (ctx == NULL) {
		return NULL;
	}
	jclass context_class = (*env)->GetObjectClass(env, ctx);
	if (failed(env) || context_class == NULL) {
		return NULL;
	}
	jmethodID get_loader = (*env)->GetMethodID(
		env, context_class, "getClassLoader", "()Ljava/lang/ClassLoader;");
	if (failed(env) || get_loader == NULL) {
		return NULL;
	}
	jobject loader = (*env)->CallObjectMethod(env, ctx, get_loader);
	if (failed(env) || loader == NULL) {
		return NULL;
	}
	jclass loader_class = (*env)->GetObjectClass(env, loader);
	if (failed(env) || loader_class == NULL) {
		return NULL;
	}
	jmethodID load_class = (*env)->GetMethodID(
		env, loader_class, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
	if (failed(env) || load_class == NULL) {
		return NULL;
	}
	jstring name = (*env)->NewStringUTF(env, BRIDGE_CLASS);
	if (failed(env) || name == NULL) {
		return NULL;
	}
	jclass bridge = (jclass)(*env)->CallObjectMethod(env, loader, load_class, name);
	if (failed(env)) {
		return NULL;
	}
	return bridge;
}

static jmethodID bridge_method(JNIEnv *env, jclass bridge,
		const char *name, const char *signature) {
	jmethodID method = (*env)->GetStaticMethodID(env, bridge, name, signature);
	if (failed(env)) {
		return NULL;
	}
	return method;
}

static jstring text(JNIEnv *env, const uint16_t *chars, int length) {
	if (chars == NULL || length <= 0) {
		chars = empty_text;
		length = 0;
	}
	jstring value = (*env)->NewString(env, (const jchar *)chars, (jsize)length);
	if (failed(env)) {
		return NULL;
	}
	return value;
}

// begin enters a local frame and resolves the bridge class and one method.
static int begin(JNIEnv *env, jobject ctx, const char *name,
		const char *signature, jclass *bridge, jmethodID *method) {
	if ((*env)->PushLocalFrame(env, LOCAL_FRAME) != 0) {
		failed(env);
		return -1;
	}
	*bridge = bridge_class(env, ctx);
	if (*bridge == NULL) {
		(*env)->PopLocalFrame(env, NULL);
		return -1;
	}
	*method = bridge_method(env, *bridge, name, signature);
	if (*method == NULL) {
		(*env)->PopLocalFrame(env, NULL);
		return -1;
	}
	return 0;
}

static int finish(JNIEnv *env, int status) {
	(*env)->PopLocalFrame(env, NULL);
	return status;
}

int pm_bio_status(uintptr_t env_handle, uintptr_t ctx_handle, int *out) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	if (begin(env, ctx, "status", "(Landroid/content/Context;)I",
			&bridge, &method) != 0) {
		return -1;
	}
	jint value = (*env)->CallStaticIntMethod(env, bridge, method, ctx);
	if (failed(env)) {
		return finish(env, -1);
	}
	*out = (int)value;
	return finish(env, 0);
}

static int alias_query(uintptr_t env_handle, uintptr_t ctx_handle,
		const char *name, const char *signature, int boolean_result,
		const uint16_t *alias, int alias_length, int *out) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	if (begin(env, ctx, name, signature, &bridge, &method) != 0) {
		return -1;
	}
	jstring java_alias = text(env, alias, alias_length);
	if (java_alias == NULL) {
		return finish(env, -1);
	}
	if (boolean_result) {
		jboolean value = (*env)->CallStaticBooleanMethod(
			env, bridge, method, ctx, java_alias);
		if (failed(env)) {
			return finish(env, -1);
		}
		*out = value == JNI_TRUE ? 1 : 0;
	} else {
		jint value = (*env)->CallStaticIntMethod(
			env, bridge, method, ctx, java_alias);
		if (failed(env)) {
			return finish(env, -1);
		}
		*out = (int)value;
	}
	return finish(env, 0);
}

int pm_bio_enrolled(uintptr_t env, uintptr_t ctx,
		const uint16_t *alias, int alias_length, int *out) {
	return alias_query(env, ctx, "enrolled",
		"(Landroid/content/Context;Ljava/lang/String;)Z", 1,
		alias, alias_length, out);
}

int pm_bio_check(uintptr_t env, uintptr_t ctx,
		const uint16_t *alias, int alias_length, int *out) {
	return alias_query(env, ctx, "check",
		"(Landroid/content/Context;Ljava/lang/String;)I", 0,
		alias, alias_length, out);
}

int pm_bio_enroll(uintptr_t env_handle, uintptr_t ctx_handle,
		const uint16_t *alias, int alias_length,
		const void *key, int key_length,
		const uint16_t *title, int title_length,
		const uint16_t *subtitle, int subtitle_length,
		const uint16_t *cancel, int cancel_length,
		int *out) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	*out = RESULT_FAILED;
	if (key == NULL || key_length <= 0 || key_length > KEY_CAPACITY) {
		return -1;
	}
	if (begin(env, ctx, "enroll",
			"(Landroid/content/Context;Ljava/lang/String;[B"
			"Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I",
			&bridge, &method) != 0) {
		return -1;
	}
	jstring java_alias = text(env, alias, alias_length);
	jstring java_title = java_alias ? text(env, title, title_length) : NULL;
	jstring java_subtitle = java_title ? text(env, subtitle, subtitle_length) : NULL;
	jstring java_cancel = java_subtitle ? text(env, cancel, cancel_length) : NULL;
	if (java_cancel == NULL) {
		return finish(env, -1);
	}
	jbyteArray secret = (*env)->NewByteArray(env, (jsize)key_length);
	if (failed(env) || secret == NULL) {
		return finish(env, -1);
	}
	(*env)->SetByteArrayRegion(env, secret, 0, (jsize)key_length, (const jbyte *)key);
	if (failed(env)) {
		return finish(env, -1);
	}
	jint value = (*env)->CallStaticIntMethod(env, bridge, method, ctx,
		java_alias, secret, java_title, java_subtitle, java_cancel);
	int call_failed = failed(env);
	// Bridge.enroll wipes the array itself; this covers a call that threw
	// before reaching its finally block.
	(*env)->SetByteArrayRegion(env, secret, 0, (jsize)key_length, zeros);
	failed(env);
	if (call_failed) {
		return finish(env, -1);
	}
	*out = (int)value;
	return finish(env, 0);
}

int pm_bio_unlock(uintptr_t env_handle, uintptr_t ctx_handle,
		const uint16_t *alias, int alias_length,
		const uint16_t *title, int title_length,
		const uint16_t *subtitle, int subtitle_length,
		const uint16_t *cancel, int cancel_length,
		void *buffer, int capacity, int *written,
		int *out) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	*out = RESULT_FAILED;
	*written = 0;
	if (buffer == NULL || capacity <= 0 || capacity > KEY_CAPACITY) {
		return -1;
	}
	if (begin(env, ctx, "unlock",
			"(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;"
			"Ljava/lang/String;Ljava/lang/String;[I)[B",
			&bridge, &method) != 0) {
		return -1;
	}
	jstring java_alias = text(env, alias, alias_length);
	jstring java_title = java_alias ? text(env, title, title_length) : NULL;
	jstring java_subtitle = java_title ? text(env, subtitle, subtitle_length) : NULL;
	jstring java_cancel = java_subtitle ? text(env, cancel, cancel_length) : NULL;
	if (java_cancel == NULL) {
		return finish(env, -1);
	}
	jintArray result = (*env)->NewIntArray(env, 1);
	if (failed(env) || result == NULL) {
		return finish(env, -1);
	}
	jbyteArray secret = (jbyteArray)(*env)->CallStaticObjectMethod(env, bridge,
		method, ctx, java_alias, java_title, java_subtitle, java_cancel, result);
	if (failed(env)) {
		return finish(env, -1);
	}
	jint code = RESULT_FAILED;
	(*env)->GetIntArrayRegion(env, result, 0, 1, &code);
	if (failed(env)) {
		code = RESULT_FAILED;
	}
	if (secret != NULL) {
		jsize length = (*env)->GetArrayLength(env, secret);
		if (failed(env)) {
			length = 0;
			code = RESULT_FAILED;
		}
		if (code == 0 && length > 0 && length <= capacity) {
			(*env)->GetByteArrayRegion(env, secret, 0, length, (jbyte *)buffer);
			if (failed(env)) {
				memset(buffer, 0, (size_t)capacity);
				code = RESULT_FAILED;
			} else {
				*written = (int)length;
			}
		} else if (code == 0) {
			code = RESULT_FAILED;
		}
		// Overwrite the Java copy of the vault key before releasing it.
		jsize remaining = length;
		jsize offset = 0;
		while (remaining > 0) {
			jsize chunk = remaining > KEY_CAPACITY ? KEY_CAPACITY : remaining;
			(*env)->SetByteArrayRegion(env, secret, offset, chunk, zeros);
			if (failed(env)) {
				break;
			}
			offset += chunk;
			remaining -= chunk;
		}
	} else if (code == 0) {
		code = RESULT_FAILED;
	}
	*out = (int)code;
	return finish(env, 0);
}

int pm_bio_unenroll(uintptr_t env_handle, uintptr_t ctx_handle,
		const uint16_t *alias, int alias_length) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	if (begin(env, ctx, "unenroll",
			"(Landroid/content/Context;Ljava/lang/String;)V",
			&bridge, &method) != 0) {
		return -1;
	}
	jstring java_alias = text(env, alias, alias_length);
	if (java_alias == NULL) {
		return finish(env, -1);
	}
	(*env)->CallStaticVoidMethod(env, bridge, method, ctx, java_alias);
	if (failed(env)) {
		return finish(env, -1);
	}
	return finish(env, 0);
}

int pm_bio_security_level(uintptr_t env_handle, uintptr_t ctx_handle,
		const uint16_t *alias, int alias_length, int *out) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	if (begin(env, ctx, "securityLevel", "(Ljava/lang/String;)I",
			&bridge, &method) != 0) {
		return -1;
	}
	jstring java_alias = text(env, alias, alias_length);
	if (java_alias == NULL) {
		return finish(env, -1);
	}
	jint value = (*env)->CallStaticIntMethod(env, bridge, method, java_alias);
	if (failed(env)) {
		return finish(env, -1);
	}
	*out = (int)value;
	return finish(env, 0);
}

int pm_bio_open_settings(uintptr_t env_handle, uintptr_t ctx_handle, int *out) {
	JNIEnv *env = (JNIEnv *)env_handle;
	jobject ctx = (jobject)ctx_handle;
	jclass bridge;
	jmethodID method;
	if (begin(env, ctx, "openSettings", "(Landroid/content/Context;)Z",
			&bridge, &method) != 0) {
		return -1;
	}
	jboolean value = (*env)->CallStaticBooleanMethod(env, bridge, method, ctx);
	if (failed(env)) {
		return finish(env, -1);
	}
	*out = value == JNI_TRUE ? 1 : 0;
	return finish(env, 0);
}
