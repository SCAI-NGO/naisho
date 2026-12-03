// SPDX-License-Identifier: AGPL-3.0-or-later
package org.scaingo.naisho;

import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        // Local plugins must be registered before the bridge is created in super.onCreate.
        registerPlugin(NaishoNativePlugin.class);
        super.onCreate(savedInstanceState);
        // No screenshots, no screen recording, no thumbnail in the recent-apps list (discretion, C2Duress).
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        // No autofill service (password managers, Google autofill) sees or saves anything typed in the app.
        // Also set in res/layout/capacitor_bridge_layout_main.xml; repeated here in case that override is lost.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && bridge != null && bridge.getWebView() != null) {
            bridge.getWebView().setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        }
    }
}
