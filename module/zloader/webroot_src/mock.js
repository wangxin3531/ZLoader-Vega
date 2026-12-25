/* 独立 WebUI 桌面调试开关（不打包进 module）：在 index.html 中已内置 ?mock=1 与 window.ZLOADER_MOCK 开关，
 * 会生成 420 个模拟应用，用于布局与虚拟滚动回归。此文件供桌面浏览器手动注入或本地调试使用。 */
(function () {
  window.ZLOADER_MOCK = true;
  window.ZLOADER_MOCK_APPS = 420;
})();

window.ZLOADER_MOCK_VERSION = 'v0.6.3-119-00000-release';
