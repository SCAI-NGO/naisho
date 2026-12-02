// SPDX-License-Identifier: AGPL-3.0-or-later
package org.scaingo.naisho;

import android.webkit.CookieManager;
import android.webkit.WebStorage;
import android.webkit.WebView;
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

    /**
     * After Jericho or a wipe: forget everything the WebView itself keeps (web storage, HTTP cache, cookies, the
     * network service's record of hosts it talked to and their HSTS state), so the device looks like a new install.
     */
    @PluginMethod
    public void wipeWebData(PluginCall call) {
        getActivity().runOnUiThread(() -> {
            try {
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
