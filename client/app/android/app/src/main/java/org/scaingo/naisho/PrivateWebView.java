// SPDX-License-Identifier: AGPL-3.0-or-later
package org.scaingo.naisho;

import android.content.Context;
import android.util.AttributeSet;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import com.getcapacitor.CapacitorWebView;

/**
 * Capacitor's WebView, with every text field asking the keyboard not to learn from what is typed (no personalised
 * suggestions, no typing history; honoured by Gboard and most other keyboards). Used through the app's override of
 * res/layout/capacitor_bridge_layout_main.xml; the bridge finds it by its id and treats it as a CapacitorWebView.
 */
public class PrivateWebView extends CapacitorWebView {

    public PrivateWebView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    @Override
    public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
        InputConnection connection = super.onCreateInputConnection(outAttrs);
        outAttrs.imeOptions |= EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;
        return connection;
    }
}
