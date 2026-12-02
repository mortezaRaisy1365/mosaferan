package ir.mosaferan.app

import android.app.Activity
import android.os.Bundle
import android.webkit.WebChromeClient
import android.content.Intent
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.graphics.Color
import android.view.Gravity

class MainActivity : Activity() {
    private lateinit var webView: WebView
    private val homeUrl = "https://mosaferan365.ir/"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(16, 59, 50)
        window.navigationBarColor = Color.rgb(16, 59, 50)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(251, 248, 241))
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(18, 10, 18, 10)
            setBackgroundColor(Color.rgb(16, 59, 50))
        }
        val title = TextView(this).apply {
            text = "⌂  مسافران"
            textSize = 20f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER_VERTICAL
        }
        val refresh = Button(this).apply {
            text = "تازه‌سازی"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.rgb(35, 107, 88))
            setOnClickListener { if (::webView.isInitialized) webView.reload() }
        }
        header.addView(title, LinearLayout.LayoutParams(0, 52, 1f))
        header.addView(refresh)
        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.loadsImagesAutomatically = true
            settings.javaScriptCanOpenWindowsAutomatically = false
            webChromeClient = WebChromeClient()
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val uri = request?.url ?: return false
                    val host = uri.host.orEmpty()
                    val isMosaferanPage =
                        uri.scheme == "https" &&
                        (host == "mosaferan365.ir" || host == "www.mosaferan365.ir")

                    if (isMosaferanPage) return false

                    // Open phone, email, map, and other external links in their proper apps.
                    return try {
                        startActivity(Intent(Intent.ACTION_VIEW, uri))
                        true
                    } catch (_: Exception) {
                        false
                    }
                }
            }
            loadUrl(homeUrl)
        }
        root.addView(header)
        root.addView(webView, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))
        setContentView(root)
    }

    @Deprecated("Deprecated in Android")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) webView.goBack()
        else super.onBackPressed()
    }

    override fun onDestroy() {
        if (::webView.isInitialized) webView.destroy()
        super.onDestroy()
    }
}
