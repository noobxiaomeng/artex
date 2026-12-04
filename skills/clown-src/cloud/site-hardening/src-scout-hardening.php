<?php
/**
 * Plugin Name: src-scout Hardening
 * Description: 站点加固：禁用 XML-RPC、挡用户名枚举、登录失败限速、统一登录报错、禁止后台改源码。**删除本文件即完全回滚**。
 * Version:     1.0
 * Author:      src-scout
 *
 * 部署位置：/www/wwwroot/your-server.example.com/wp-content/mu-plugins/src-scout-hardening.php
 * 说明：mu-plugin（must-use plugin）自动生效，不需要在后台启用，也不会被后台误停用。
 *       所有逻辑都只读/只影响登录与枚举行为，不改任何站点内容。
 */

if (!defined('ABSPATH')) {
    exit;
}

/* -------------------------------------------------------------------------
 * 1) 禁止在后台编辑主题/插件源码（减少后台被拿下后的利用面）
 * ---------------------------------------------------------------------- */
if (!defined('DISALLOW_FILE_EDIT')) {
    define('DISALLOW_FILE_EDIT', true);
}

/* -------------------------------------------------------------------------
 * 2) 彻底停用 XML-RPC
 *    —— 日志里 24 小时有 1024 次 xmlrpc.php 请求，这是爆破与放大的常用通道。
 *    —— 这里在 init 阶段直接 403，比只挂 filter 更彻底（不进 RPC 处理流程）。
 * ---------------------------------------------------------------------- */
add_filter('xmlrpc_enabled', '__return_false');
add_filter('xmlrpc_methods', function ($methods) {
    return array();
});

add_action('init', function () {
    if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
        status_header(403);
        header('Content-Type: text/plain; charset=utf-8');
        exit('XML-RPC is disabled on this site.');
    }
}, 0);

/* -------------------------------------------------------------------------
 * 3) 挡用户名枚举
 *    —— 日志里 14 个 IP 在用 ?author=N 与 REST users 接口扒用户名。
 * ---------------------------------------------------------------------- */
add_action('template_redirect', function () {
    if (is_admin() || is_user_logged_in()) {
        return;
    }
    if (isset($_GET['author'])) {
        wp_safe_redirect(home_url('/'), 301);
        exit;
    }
}, 1);

// 作者归档页（/author/<登录名>/ 或 /index.php/author/<登录名>/）在未登录时同样暴露登录用户名，
// 单作者博客不需要这个页面 → 未登录一律跳首页（2026-09-15 补：?author=N 挡住后发现的残留面）
// 注意：**不区分是否登录**——单作者博客不需要作者归档页；若只对未登录跳转，
// 宝塔「网站加速」的预热/爬虫若带登录态抓到该页，会把 200 写进公共缓存再发给匿名访客。
add_action('template_redirect', function () {
    if (is_admin() || (defined('REST_REQUEST') && REST_REQUEST)) {
        return;
    }
    if (is_author()) {
        wp_safe_redirect(home_url('/'), 301);
        exit;
    }
}, 1);

add_filter('rest_endpoints', function ($endpoints) {
    if (is_user_logged_in()) {
        return $endpoints;
    }
    foreach (array('/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)') as $route) {
        if (isset($endpoints[$route])) {
            unset($endpoints[$route]);
        }
    }
    return $endpoints;
});

/* -------------------------------------------------------------------------
 * 4) 登录失败限速（同一 IP）：窗口内失败达到上限 → 锁一段时间
 *    阈值取宽松值，正常输错不会触发；脚本化爆破会立刻撞墙。
 * ---------------------------------------------------------------------- */
if (!defined('SRC_SCOUT_LOGIN_MAX')) {
    define('SRC_SCOUT_LOGIN_MAX', 10);      // 窗口内允许的失败次数
}
if (!defined('SRC_SCOUT_LOGIN_WINDOW')) {
    define('SRC_SCOUT_LOGIN_WINDOW', 600);  // 统计窗口（秒）
}
if (!defined('SRC_SCOUT_LOGIN_LOCK')) {
    define('SRC_SCOUT_LOGIN_LOCK', 1800);   // 触发后的锁定时间（秒）
}

function src_scout_client_ip()
{
    return isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : 'unknown';
}

function src_scout_login_key($suffix = '')
{
    return 'sslg_' . md5(src_scout_client_ip()) . $suffix;
}

add_action('login_init', function () {
    if (get_transient(src_scout_login_key('_lock'))) {
        status_header(429);
        wp_die(
            '登录尝试过于频繁，请 30 分钟后再试。',
            'Too Many Requests',
            array('response' => 429)
        );
    }
}, 1);

add_action('wp_login_failed', function () {
    $key = src_scout_login_key();
    $n = (int) get_transient($key) + 1;
    set_transient($key, $n, SRC_SCOUT_LOGIN_WINDOW);
    if ($n >= SRC_SCOUT_LOGIN_MAX) {
        set_transient(src_scout_login_key('_lock'), 1, SRC_SCOUT_LOGIN_LOCK);
    }
});

add_action('wp_login', function () {
    delete_transient(src_scout_login_key());
    delete_transient(src_scout_login_key('_lock'));
});

/* -------------------------------------------------------------------------
 * 5) 统一登录报错，避免通过报错差异区分「用户名不存在」与「密码错误」
 * ---------------------------------------------------------------------- */
add_filter('login_errors', function () {
    return '用户名或密码不正确。';
});
