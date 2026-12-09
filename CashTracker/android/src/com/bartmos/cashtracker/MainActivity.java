package com.bartmos.cashtracker;

import android.app.Activity;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/**
 * Обёртка вокруг веб-приложения CashTracker.
 * Страницы лежат в assets, интернет не нужен, данные — в localStorage WebView.
 */
@SuppressWarnings("deprecation")
public class MainActivity extends Activity {

  private static final String START_PAGE = "file:///android_asset/index.html";

  private WebView webView;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);

    webView = new WebView(this);
    webView.setBackgroundColor(Color.BLACK);
    webView.setOverScrollMode(View.OVER_SCROLL_NEVER);
    webView.setVerticalScrollBarEnabled(false);
    webView.setHorizontalScrollBarEnabled(false);

    WebSettings settings = webView.getSettings();
    settings.setJavaScriptEnabled(true);
    settings.setDomStorageEnabled(true);
    settings.setDatabaseEnabled(true);
    settings.setAllowFileAccess(true);
    settings.setAllowContentAccess(true);
    // Ширина вёрстки = ширина самого WebView, а не «широкий вьюпорт».
    // На внешнем экране Z Flip 7 wide viewport давал ширину всей панели, а не
    // видимого окна, и интерфейс уезжал вправо и обрезался.
    settings.setUseWideViewPort(false);
    settings.setLoadWithOverviewMode(false);
    settings.setSupportZoom(false);
    settings.setBuiltInZoomControls(false);
    settings.setTextZoom(100);

    // Страницы лежат внутри APK по адресу file:///android_asset/... WebView
    // кэширует эти ресурсы, а URL при обновлении не меняется — поэтому после
    // установки новой версии могла показываться старая страница. Отключаем кэш
    // и очищаем его при каждом запуске (данные в localStorage не трогаются).
    settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
    webView.clearCache(true);

    webView.setWebViewClient(new WebViewClient());
    webView.loadUrl(START_PAGE);

    setContentView(webView);
    goFullscreen();
  }

  private void goFullscreen() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      getWindow().setDecorFitsSystemWindows(false);
      WindowInsetsController controller = getWindow().getInsetsController();
      if (controller != null) {
        controller.hide(WindowInsets.Type.systemBars());
        controller.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
      }
      return;
    }

    getWindow().getDecorView().setSystemUiVisibility(
        View.SYSTEM_UI_FLAG_LAYOUT_STABLE
            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
            | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
            | View.SYSTEM_UI_FLAG_FULLSCREEN
            | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
  }

  @Override
  public void onWindowFocusChanged(boolean hasFocus) {
    super.onWindowFocusChanged(hasFocus);
    if (hasFocus) goFullscreen();
  }

  @Override
  public void onBackPressed() {
    if (webView != null && webView.canGoBack()) {
      webView.goBack();
      return;
    }
    super.onBackPressed();
  }

  @Override
  protected void onDestroy() {
    if (webView != null) {
      webView.destroy();
      webView = null;
    }
    super.onDestroy();
  }
}
