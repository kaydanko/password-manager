// The Android half of biometric unlock. Go calls these static methods through
// JNI (internal/platform/biometrics/bridge_android.c); nothing else uses them.
//
// The class exists only because BiometricPrompt reports its result to an
// AuthenticationCallback, which is an abstract class. JNI cannot subclass a
// Java class at run time on Android, so the callback has to be real bytecode.
// build/android/package.sh compiles this file, converts it with d8, and adds
// it to the APK as classes2.dex beside Fyne's own classes.dex.
//
// What is stored: the 32-byte vault key, encrypted with AES-256-GCM under a
// key that lives in AndroidKeyStore and is never exported. That key requires a
// Class 3 (BIOMETRIC_STRONG) check for every single use and is invalidated by
// the system when fingerprints or faces are added or all are removed. The
// master password never reaches this class.
//
// Every public method except openSettings blocks, and enroll/unlock wait for
// the user. They must be called from a background thread (Go's JNI thread),
// never from the Android main thread, which delivers the prompt's callbacks.
package com.syntrope.passwordmanager.biometric;

import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

public final class Bridge {
    // Device status codes. They must match the bridgeStatus constants in
    // internal/platform/biometrics/android.go.
    public static final int READY = 0;
    public static final int NO_HARDWARE = 1;
    public static final int NONE_ENROLLED = 2;
    public static final int HARDWARE_UNAVAILABLE = 3;
    public static final int SECURITY_UPDATE_REQUIRED = 4;
    public static final int ANDROID_TOO_OLD = 5;
    public static final int UNKNOWN = 6;

    // Operation results. They must match the bridgeResult constants in
    // internal/platform/biometrics/android.go.
    public static final int OK = 0;
    public static final int CANCELLED = 1;
    public static final int LOCKED_OUT = 2;
    public static final int INVALIDATED = 3;
    public static final int NOT_ENROLLED = 4;
    public static final int UNAVAILABLE = 5;
    public static final int FAILED = 6;

    // Hardware levels reported by securityLevel.
    public static final int LEVEL_UNKNOWN = 0;
    public static final int LEVEL_SOFTWARE = 1;
    public static final int LEVEL_SECURE_HARDWARE = 2;

    private static final int MINIMUM_SDK = 30;
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String PREFERENCES = "biometric-unlock";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int TAG_BITS = 128;
    private static final int IV_BYTES = 12;
    private static final byte FORMAT = 1;
    // A prompt nobody answers must not pin a Go goroutine forever: shutdown
    // waits for running jobs.
    private static final long PROMPT_TIMEOUT_SECONDS = 300;

    private Bridge() {}

    /** Reports whether a BIOMETRIC_STRONG prompt can be shown right now. */
    public static int status(Context context) {
        if (Build.VERSION.SDK_INT < MINIMUM_SDK) {
            return ANDROID_TOO_OLD;
        }
        BiometricManager manager = context.getSystemService(BiometricManager.class);
        if (manager == null) {
            return NO_HARDWARE;
        }
        switch (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                return READY;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
                return NO_HARDWARE;
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                return NONE_ENROLLED;
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
                return HARDWARE_UNAVAILABLE;
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return SECURITY_UPDATE_REQUIRED;
            default:
                return UNKNOWN;
        }
    }

    /** Reports whether a wrapped key is stored for alias. Never prompts. */
    public static boolean enrolled(Context context, String alias) {
        return Build.VERSION.SDK_INT >= MINIMUM_SDK && preferences(context).contains(alias);
    }

    /**
     * Checks, without prompting, whether a stored wrapped key can still be
     * opened. Initialising the cipher is enough: the keystore refuses with
     * KeyPermanentlyInvalidatedException once the enrolled biometrics change.
     * An invalidated entry is removed here.
     */
    public static int check(Context context, String alias) {
        if (Build.VERSION.SDK_INT < MINIMUM_SDK) {
            return UNAVAILABLE;
        }
        byte[] blob = load(context, alias);
        if (blob == null) {
            return NOT_ENROLLED;
        }
        if (blob.length == 0) {
            remove(context, alias);
            return INVALIDATED;
        }
        try {
            decryptingCipher(alias, blob);
            return OK;
        } catch (KeyPermanentlyInvalidatedException | MissingKeyException e) {
            remove(context, alias);
            return INVALIDATED;
        } catch (Exception e) {
            return FAILED;
        }
    }

    /**
     * Creates a fresh keystore key, asks for a strong biometric check, and
     * stores secret encrypted under that key. secret is wiped before return.
     */
    public static int enroll(Context context, String alias, byte[] secret,
            String title, String subtitle, String cancel) {
        try {
            if (Build.VERSION.SDK_INT < MINIMUM_SDK || status(context) != READY) {
                return UNAVAILABLE;
            }
            remove(context, alias);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, generate(alias));
            Outcome outcome = authenticate(context, cipher, title, subtitle, cancel);
            if (outcome.code != OK) {
                deleteKey(alias);
                return outcome.code;
            }
            byte[] iv = outcome.cipher.getIV();
            byte[] sealed = outcome.cipher.doFinal(secret);
            if (iv == null || iv.length != IV_BYTES) {
                deleteKey(alias);
                return FAILED;
            }
            byte[] blob = new byte[1 + IV_BYTES + sealed.length];
            blob[0] = FORMAT;
            System.arraycopy(iv, 0, blob, 1, IV_BYTES);
            System.arraycopy(sealed, 0, blob, 1 + IV_BYTES, sealed.length);
            boolean saved = preferences(context).edit()
                    .putString(alias, Base64.encodeToString(blob, Base64.NO_WRAP))
                    .commit();
            if (!saved) {
                deleteKey(alias);
                return FAILED;
            }
            return OK;
        } catch (Exception e) {
            remove(context, alias);
            return FAILED;
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /**
     * Asks for a strong biometric check and returns the stored secret.
     * result[0] receives the outcome; the return value is null unless it is OK.
     * The caller copies the bytes and then overwrites the array.
     */
    public static byte[] unlock(Context context, String alias,
            String title, String subtitle, String cancel, int[] result) {
        result[0] = FAILED;
        if (Build.VERSION.SDK_INT < MINIMUM_SDK) {
            result[0] = UNAVAILABLE;
            return null;
        }
        byte[] blob = load(context, alias);
        if (blob == null) {
            result[0] = NOT_ENROLLED;
            return null;
        }
        if (blob.length == 0) {
            remove(context, alias);
            result[0] = INVALIDATED;
            return null;
        }
        Cipher cipher;
        try {
            cipher = decryptingCipher(alias, blob);
        } catch (KeyPermanentlyInvalidatedException | MissingKeyException e) {
            remove(context, alias);
            result[0] = INVALIDATED;
            return null;
        } catch (Exception e) {
            return null;
        }
        Outcome outcome = authenticate(context, cipher, title, subtitle, cancel);
        if (outcome.code != OK) {
            result[0] = outcome.code;
            return null;
        }
        try {
            byte[] secret = outcome.cipher.doFinal(blob, 1 + IV_BYTES, blob.length - 1 - IV_BYTES);
            result[0] = OK;
            return secret;
        } catch (AEADBadTagException e) {
            // A wrapped key that no longer authenticates can never open again.
            remove(context, alias);
            result[0] = INVALIDATED;
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    /** Removes the wrapped key and its keystore key. Missing entries are fine. */
    public static void unenroll(Context context, String alias) {
        remove(context, alias);
    }

    /** Reports where the keystore keeps the key for alias. */
    public static int securityLevel(String alias) {
        if (Build.VERSION.SDK_INT < MINIMUM_SDK) {
            return LEVEL_UNKNOWN;
        }
        try {
            Key key = keyStore().getKey(alias, null);
            if (!(key instanceof SecretKey)) {
                return LEVEL_UNKNOWN;
            }
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), KEYSTORE);
            KeyInfo info = (KeyInfo) factory.getKeySpec((SecretKey) key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) {
                switch (info.getSecurityLevel()) {
                    case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT:
                    case KeyProperties.SECURITY_LEVEL_STRONGBOX:
                    case KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE:
                        return LEVEL_SECURE_HARDWARE;
                    case KeyProperties.SECURITY_LEVEL_SOFTWARE:
                        return LEVEL_SOFTWARE;
                    default:
                        return LEVEL_UNKNOWN;
                }
            }
            return legacyInsideSecureHardware(info) ? LEVEL_SECURE_HARDWARE : LEVEL_SOFTWARE;
        } catch (Exception e) {
            return LEVEL_UNKNOWN;
        }
    }

    @SuppressWarnings("deprecation")
    private static boolean legacyInsideSecureHardware(KeyInfo info) {
        return info.isInsideSecureHardware();
    }

    /**
     * Opens the system screen where fingerprints or faces are added. Android
     * 11 and newer have a dedicated enrolment screen; a phone that does not
     * offer it gets the general security settings instead. Returns false only
     * when no settings screen could be started at all.
     */
    public static boolean openSettings(final Context context) {
        final Intent[] candidates;
        if (Build.VERSION.SDK_INT >= MINIMUM_SDK) {
            Intent enroll = new Intent(Settings.ACTION_BIOMETRIC_ENROLL);
            enroll.putExtra(Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                    BiometricManager.Authenticators.BIOMETRIC_STRONG);
            candidates = new Intent[] {
                enroll,
                new Intent(Settings.ACTION_SECURITY_SETTINGS),
                new Intent(Settings.ACTION_SETTINGS),
            };
        } else {
            candidates = new Intent[] {
                new Intent(Settings.ACTION_SECURITY_SETTINGS),
                new Intent(Settings.ACTION_SETTINGS),
            };
        }
        final AtomicBoolean started = new AtomicBoolean(false);
        final CountDownLatch done = new CountDownLatch(1);
        Runnable start = new Runnable() {
            @Override
            public void run() {
                try {
                    for (Intent candidate : candidates) {
                        if (candidate.resolveActivity(context.getPackageManager()) == null) {
                            continue;
                        }
                        try {
                            context.startActivity(candidate);
                            started.set(true);
                            return;
                        } catch (ActivityNotFoundException | SecurityException e) {
                            // Try the next, more general screen.
                        }
                    }
                } finally {
                    done.countDown();
                }
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            start.run();
        } else {
            new Handler(Looper.getMainLooper()).post(start);
            try {
                done.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return started.get();
    }

    // --- prompt -------------------------------------------------------------

    private static final class Outcome {
        final int code;
        final Cipher cipher;

        Outcome(int code, Cipher cipher) {
            this.code = code;
            this.cipher = cipher;
        }
    }

    private static Outcome authenticate(final Context context, final Cipher cipher,
            final String title, final String subtitle, final String cancel) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            // Waiting here would block the thread that delivers the result.
            return new Outcome(FAILED, null);
        }
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicBoolean finished = new AtomicBoolean(false);
        final Outcome[] outcome = { new Outcome(CANCELLED, null) };
        final CancellationSignal cancellation = new CancellationSignal();
        final Executor executor = context.getMainExecutor();

        final class Finish {
            void with(Outcome result) {
                if (finished.compareAndSet(false, true)) {
                    outcome[0] = result;
                    done.countDown();
                }
            }
        }
        final Finish finish = new Finish();

        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                try {
                    BiometricPrompt.Builder builder = new BiometricPrompt.Builder(context)
                            .setTitle(title)
                            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                            .setNegativeButton(cancel, executor, new DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(DialogInterface dialog, int which) {
                                    finish.with(new Outcome(CANCELLED, null));
                                }
                            });
                    if (subtitle != null && !subtitle.isEmpty()) {
                        builder.setSubtitle(subtitle);
                    }
                    builder.build().authenticate(
                            new BiometricPrompt.CryptoObject(cipher),
                            cancellation,
                            executor,
                            new BiometricPrompt.AuthenticationCallback() {
                                @Override
                                public void onAuthenticationSucceeded(
                                        BiometricPrompt.AuthenticationResult result) {
                                    BiometricPrompt.CryptoObject crypto = result.getCryptoObject();
                                    if (crypto == null || crypto.getCipher() == null) {
                                        finish.with(new Outcome(FAILED, null));
                                        return;
                                    }
                                    finish.with(new Outcome(OK, crypto.getCipher()));
                                }

                                @Override
                                public void onAuthenticationError(int code, CharSequence message) {
                                    finish.with(new Outcome(promptError(code), null));
                                }

                                @Override
                                public void onAuthenticationFailed() {
                                    // One rejected finger or face. The prompt
                                    // stays open and lets the person try again.
                                }
                            });
                } catch (Exception e) {
                    finish.with(new Outcome(FAILED, null));
                }
            }
        });

        try {
            if (!done.await(PROMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                cancellation.cancel();
                finish.with(new Outcome(CANCELLED, null));
            }
        } catch (InterruptedException e) {
            cancellation.cancel();
            finish.with(new Outcome(CANCELLED, null));
            Thread.currentThread().interrupt();
        }
        return outcome[0];
    }

    private static int promptError(int code) {
        switch (code) {
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:
                return LOCKED_OUT;
            case BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE:
            case BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT:
            case BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS:
            case BiometricPrompt.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return UNAVAILABLE;
            case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT:
                return CANCELLED;
            default:
                return FAILED;
        }
    }

    // --- keys ---------------------------------------------------------------

    private static final class MissingKeyException extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore store = KeyStore.getInstance(KEYSTORE);
        store.load(null);
        return store;
    }

    private static SecretKey generate(String alias) throws Exception {
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)
                // Zero seconds: every encryption and decryption needs its own
                // Class 3 biometric check, bound to that one operation.
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .build();
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        generator.init(spec);
        return generator.generateKey();
    }

    private static Cipher decryptingCipher(String alias, byte[] blob) throws Exception {
        Key key = keyStore().getKey(alias, null);
        if (!(key instanceof SecretKey)) {
            throw new MissingKeyException();
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, blob, 1, IV_BYTES));
        return cipher;
    }

    private static void deleteKey(String alias) {
        try {
            KeyStore store = keyStore();
            if (store.containsAlias(alias)) {
                store.deleteEntry(alias);
            }
        } catch (Exception e) {
            // Nothing else can be done; the wrapped key is removed separately.
        }
    }

    private static void remove(Context context, String alias) {
        preferences(context).edit().remove(alias).commit();
        deleteKey(alias);
    }

    // --- storage ------------------------------------------------------------

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE);
    }

    /**
     * Returns the stored blob, null when nothing is stored, or an empty array
     * when something is stored but cannot be a wrapped key. The last case is
     * reported as an invalidated key, so the person is told and can enable
     * biometric unlock again instead of meeting a button that never works.
     */
    private static byte[] load(Context context, String alias) {
        String encoded = preferences(context).getString(alias, null);
        if (encoded == null) {
            return null;
        }
        try {
            byte[] blob = Base64.decode(encoded, Base64.NO_WRAP);
            // Version byte, 12-byte IV, and at least the 16-byte GCM tag.
            if (blob.length < 1 + IV_BYTES + TAG_BITS / 8 || blob[0] != FORMAT) {
                return new byte[0];
            }
            return blob;
        } catch (IllegalArgumentException e) {
            return new byte[0];
        }
    }
}
