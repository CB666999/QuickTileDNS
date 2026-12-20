package com.rbn.qtsettings;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.CancellationSignal;
import android.os.Process;
import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Test APK only; no dependency on the target app's Kotlin runtime. */
public final class IndependentDnsAuditReceiver extends BroadcastReceiver {
    private static final Pattern NAME = Pattern.compile("qt-upstream-[0-9a-f-]{36}\\.example\\.org");

    @Override public void onReceive(Context context, Intent intent) {
        String name = intent.getStringExtra("domain");
        if (name == null || !NAME.matcher(name).matches()) return;
        boolean explicit = intent.getBooleanExtra("explicit", false);
        PendingResult pending = goAsync();
        new Thread(() -> {
            CancellationSignal cancel = new CancellationSignal();
            String prefix = "uid=" + Process.myUid();
            try {
                ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
                Network active = cm == null ? null : cm.getActiveNetwork();
                NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
                boolean vpn = caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                prefix += " activeVpn=" + vpn;
                if (explicit && !vpn) {
                    pending.setResultData(prefix + " noVpnBinding");
                    return;
                }
                CompletableFuture<Integer> answer = new CompletableFuture<>();
                DnsResolver.getInstance().query(explicit ? active : null, name, DnsResolver.TYPE_A,
                    DnsResolver.FLAG_NO_CACHE_LOOKUP | DnsResolver.FLAG_NO_CACHE_STORE,
                    Runnable::run, cancel, new DnsResolver.Callback<List<InetAddress>>() {
                        @Override public void onAnswer(List<InetAddress> addresses, int rcode) {
                            answer.complete(rcode);
                        }
                        @Override public void onError(DnsResolver.DnsException error) {
                            answer.completeExceptionally(error);
                        }
                    });
                pending.setResultData(prefix + " rcode=" + answer.get(5, TimeUnit.SECONDS));
            } catch (Exception e) {
                Throwable cause = e instanceof java.util.concurrent.ExecutionException && e.getCause() != null
                    ? e.getCause() : e;
                String detail = cause.getClass().getSimpleName();
                if (cause instanceof DnsResolver.DnsException) {
                    detail += "." + ((DnsResolver.DnsException) cause).code;
                    if (cause.getCause() != null) detail += "." + cause.getCause().getClass().getSimpleName();
                }
                pending.setResultData(prefix + " error=" + detail);
            } finally {
                cancel.cancel();
                pending.finish();
            }
        }, "independent-dns-audit").start();
    }
}
