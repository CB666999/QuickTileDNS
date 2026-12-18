package com.rbn.qtsettings.platform.privileged;

/** Created reflectively by Shizuku, never exported as an Android service. */
public final class PrivilegedUserService extends IPrivilegedService.Stub {
    public static final String GRANT_SETTINGS = "grant_secure_settings";

    public PrivilegedUserService() {}

    // Shizuku 13.1.5 no longer exposes newProcess. The caller cannot supply a
    // command, package name, user ID or permission to this service.
    private static int grantSettings() {
        int user = android.os.Binder.getCallingUid() / 100000;
        Process process = null;
        try {
            process = new ProcessBuilder("/system/bin/pm", "grant", "--user", Integer.toString(user),
                    com.rbn.qtsettings.BuildConfig.APPLICATION_ID, android.Manifest.permission.WRITE_SECURE_SETTINGS)
                    .redirectErrorStream(true).redirectOutput(new java.io.File("/dev/null")).start();
            if (!process.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)) return PrivilegedServer.FAILED;
            return process.exitValue();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return PrivilegedServer.FAILED;
        } catch (java.io.IOException | SecurityException error) {
            return PrivilegedServer.FAILED;
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    @Override public int execute(String operation, int argument) {
        if (GRANT_SETTINGS.equals(operation) && argument == 0) return grantSettings();
        return PrivilegedServer.execute(operation, argument);
    }

    @Override public void destroy() {
        System.exit(0);
    }
}
