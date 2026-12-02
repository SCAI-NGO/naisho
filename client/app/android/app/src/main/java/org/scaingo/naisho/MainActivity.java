// SPDX-License-Identifier: AGPL-3.0-or-later
package org.scaingo.naisho;

import android.os.Bundle;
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
    }
}
