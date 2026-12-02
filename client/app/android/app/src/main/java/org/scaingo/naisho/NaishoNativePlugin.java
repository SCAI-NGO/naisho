// SPDX-License-Identifier: AGPL-3.0-or-later
package org.scaingo.naisho;

import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.webkit.CookieManager;
import android.webkit.WebStorage;
import android.webkit.WebView;
import androidx.core.content.FileProvider;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.File;

/**
 * The few things the web layer cannot do itself (src/platform/native.ts). Registered in MainActivity.
 */
@CapacitorPlugin(name = "NaishoNative")
public class NaishoNativePlugin extends Plugin {

    /** A copied code is removed from the clipboard after this long. */
    private static final long CLIPBOARD_TTL_MS = 60_000;
    private static final String CLIP_LABEL = "Naisho code";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable clearClip = this::clearOurClip;

    /**
     * Copies a code marked as sensitive (keyboards and clipboard previews do not show it, Android 13+; the extra is
     * honoured by some older systems and keyboards too) and removes it again after a minute.
     */
    @PluginMethod
    public void copySensitive(PluginCall call) {
        String text = call.getString("text");
        if (text == null) {
            call.reject("no text");
            return;
        }
        getActivity().runOnUiThread(() -> {
            try {
                ClipboardManager clipboard = (ClipboardManager) getContext().getSystemService(Context.CLIPBOARD_SERVICE);
                ClipData clip = ClipData.newPlainText(CLIP_LABEL, text);
                PersistableBundle extras = new PersistableBundle();
                String key = Build.VERSION.SDK_INT >= 33 ? ClipDescription.EXTRA_IS_SENSITIVE : "android.content.extra.IS_SENSITIVE";
                extras.putBoolean(key, true);
                clip.getDescription().setExtras(extras);
                clipboard.setPrimaryClip(clip);
                handler.removeCallbacks(clearClip);
                handler.postDelayed(clearClip, CLIPBOARD_TTL_MS);
                call.resolve();
            } catch (Exception e) {
                call.reject("copy failed");
            }
        });
    }

    /**
     * Removes our clip, but not something the user copied since, where the system lets us see the label. In the
     * background (Android 10+) it does not, and the clipboard is cleared regardless: safer than leaving the code.
     */
    private void clearOurClip() {
        try {
            ClipboardManager clipboard = (ClipboardManager) getContext().getSystemService(Context.CLIPBOARD_SERVICE);
            ClipDescription current = clipboard.getPrimaryClipDescription();
            if (current != null && !CLIP_LABEL.contentEquals(String.valueOf(current.getLabel()))) return;
            if (Build.VERSION.SDK_INT >= 28) clipboard.clearPrimaryClip();
            else clipboard.setPrimaryClip(ClipData.newPlainText("", ""));
        } catch (Exception ignored) {
            // Best effort.
        }
    }

    @Override
    protected void handleOnDestroy() {
        // Leaving the app for good: do not leave a code behind. (Not on pause: the code is copied to be pasted into
        // another app.)
        handler.removeCallbacks(clearClip);
        clearOurClip();
    }

    /**
     * "Open with": shows the apps that can view this one decrypted file (ACTION_VIEW) and grants the chosen one read
     * access to it alone, through the FileProvider. Only files inside cache/naisho-open/ are accepted.
     */
    @PluginMethod
    public void openWith(PluginCall call) {
        String path = call.getString("path");
        String mime = call.getString("mime", "application/octet-stream");
        if (path == null || mime == null || !mime.matches("[a-zA-Z]+/[a-zA-Z0-9.+-]{1,100}")) {
            call.reject("bad arguments");
            return;
        }
        try {
            File cache = getContext().getCacheDir();
            File root = new File(cache, "naisho-open").getCanonicalFile();
            File file = new File(cache, path).getCanonicalFile();
            if (!file.getPath().startsWith(root.getPath() + File.separator) || !file.isFile()) {
                call.reject("bad path");
                return;
            }
            Uri uri = FileProvider.getUriForFile(getContext(), getContext().getPackageName() + ".fileprovider", file);
            Intent view = new Intent(Intent.ACTION_VIEW);
            view.setDataAndType(uri, mime);
            view.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            Intent chooser = Intent.createChooser(view, "Open with");
            chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            getActivity().startActivity(chooser);
            call.resolve();
        } catch (ActivityNotFoundException e) {
            call.reject("no app");
        } catch (Exception e) {
            call.reject("open failed");
        }
    }

    /**
     * After Jericho or a wipe: forget everything the WebView itself keeps (web storage, HTTP cache, cookies, the
     * network service's record of hosts it talked to and their HSTS state), so the device looks like a new install.
     */
    @PluginMethod
    public void wipeWebData(PluginCall call) {
        getActivity().runOnUiThread(() -> {
            try {
                handler.removeCallbacks(clearClip);
                clearOurClip();
                WebStorage.getInstance().deleteAllData();
                WebView webView = getBridge().getWebView();
                webView.clearCache(true);
                webView.clearFormData();
                webView.clearHistory();
                CookieManager cookies = CookieManager.getInstance();
                cookies.removeAllCookies(null);
                cookies.flush();
                File profile = new File(getContext().getApplicationInfo().dataDir, "app_webview/Default");
                for (String name : new String[] { "Network Persistent State", "TransportSecurity" }) {
                    deleteQuietly(new File(profile, name));
                    deleteQuietly(new File(new File(profile, "Network"), name)); // newer WebView versions
                }
                call.resolve();
            } catch (Exception e) {
                call.reject("wipe failed");
            }
        });
    }

    private static void deleteQuietly(File file) {
        if (file.exists() && !file.delete()) file.deleteOnExit();
    }
}
