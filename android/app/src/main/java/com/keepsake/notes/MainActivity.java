package com.keepsake.notes;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.Window;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;

import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.documentfile.provider.DocumentFile;

import com.getcapacitor.BridgeActivity;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.Executors;

public class MainActivity extends BridgeActivity {
    private static final String TAG = "KeepsakeMain";

    private KeepsakeBridgeServer bridgeServer;
    private ActivityResultLauncher<Intent> folderPickerLauncher;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        bridgeServer = new KeepsakeBridgeServer(this);
        try {
            bridgeServer.start();
        } catch (Exception e) {
            Log.e(TAG, "Failed to start KeepsakeBridgeServer", e);
        }

        folderPickerLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (result.getResultCode() != Activity.RESULT_OK || result.getData() == null || result.getData().getData() == null) {
                        deliverFolderResult(null);
                        return;
                    }
                    final Uri treeUri = result.getData().getData();
                    Executors.newSingleThreadExecutor().execute(() -> {
                        try {
                            bridgeServer.clearPickedUris();
                            DocumentFile rootDoc = DocumentFile.fromTreeUri(this, treeUri);
                            JSONArray filesArr = new JSONArray();
                            if (rootDoc != null && rootDoc.isDirectory()) {
                                String rootName = rootDoc.getName();
                                if (rootName == null || rootName.isEmpty()) rootName = "Folder";
                                walkFolder(rootDoc, rootName, filesArr);
                            }
                            deliverFolderResult(filesArr.toString());
                        } catch (Exception e) {
                            Log.e(TAG, "Error walking picked folder", e);
                            deliverFolderResult("[]");
                        }
                    });
                }
        );

        super.onCreate(savedInstanceState);

        try {
            Window window = getWindow();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                window.setStatusBarColor(Color.parseColor("#21423A"));
            }
        } catch (Exception ignored) {}

        WebView webView = getBridge() != null ? getBridge().getWebView() : null;
        if (webView != null) {
            WebSettings settings = webView.getSettings();
            settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
            settings.setDomStorageEnabled(true);
            settings.setDatabaseEnabled(true);
            webView.addJavascriptInterface(new NativeJsBridge(), "KSNativeBridge");
        }

        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                WebView wv = getBridge() != null ? getBridge().getWebView() : null;
                if (wv == null) {
                    finish();
                    return;
                }
                wv.evaluateJavascript(
                        "(function(){return (typeof window.__ksHandleAndroidBack==='function' && window.__ksHandleAndroidBack()) ? '1' : '0';})()",
                        val -> {
                            if (!"\"1\"".equals(val) && !"1".equals(val)) {
                                moveTaskToBack(true);
                            }
                        }
                );
            }
        });
    }

    private void walkFolder(DocumentFile dir, String prefix, JSONArray out) {
        DocumentFile[] children = dir.listFiles();
        if (children == null) return;
        for (DocumentFile child : children) {
            String name = child.getName();
            if (name == null || name.isEmpty()) continue;
            if (child.isDirectory()) {
                walkFolder(child, prefix + "/" + name, out);
            } else if (child.isFile()) {
                try {
                    String id = bridgeServer.registerPickedUri(child.getUri());
                    JSONObject obj = new JSONObject();
                    obj.put("id", id);
                    obj.put("name", name);
                    obj.put("relativePath", prefix + "/" + name);
                    obj.put("size", child.length());
                    obj.put("type", child.getType() != null ? child.getType() : "application/octet-stream");
                    out.put(obj);
                } catch (Exception ignored) {}
            }
        }
    }

    private void deliverFolderResult(String jsonArrayOrNull) {
        runOnUiThread(() -> {
            WebView wv = getBridge() != null ? getBridge().getWebView() : null;
            if (wv == null) return;
            String arg = (jsonArrayOrNull == null) ? "null" : JSONObject.quote(jsonArrayOrNull);
            wv.evaluateJavascript(
                    "if(typeof window.__ksOnFolderPicked==='function'){window.__ksOnFolderPicked(" + arg + ");}",
                    null
            );
        });
    }

    @Override
    public void onDestroy() {
        if (bridgeServer != null) {
            bridgeServer.stop();
        }
        super.onDestroy();
    }

    public class NativeJsBridge {
        @JavascriptInterface
        public String getConfig() {
            try {
                JSONObject o = new JSONObject();
                o.put("port", bridgeServer != null ? bridgeServer.getPort() : 0);
                o.put("token", bridgeServer != null ? bridgeServer.getToken() : "");
                o.put("version", "1.18.0");
                o.put("versionCode", 11800);
                o.put("nativeFs", true);
                return o.toString();
            } catch (Exception e) {
                return "{}";
            }
        }

        @JavascriptInterface
        public void pickFolder() {
            runOnUiThread(() -> {
                try {
                    Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
                    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    folderPickerLauncher.launch(intent);
                } catch (Exception e) {
                    Log.e(TAG, "Folder picker launch failed", e);
                    deliverFolderResult(null);
                }
            });
        }
    }
}
