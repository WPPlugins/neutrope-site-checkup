<?php
/**
 * Plugin Name:       Neutrope Site Checkup
 * Description:       Check plugin updates for WordPress and PHP compatibility. Also includes manual Review Guard and offline signed reference management.
 * Version:           0.3.4
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Neutrope Inc.
 * Author URI:        https://neutrope.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       neutrope-site-checkup
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'NWPCM_VERSION', '0.3.4' );
define( 'NWPCM_PLUGIN_FILE', __FILE__ );
define( 'NWPCM_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'NWPCM_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'NWPCM_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-i18n.php';

// 依存クラスを読み込む。
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-repository.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-scanner.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-email-notifier.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-admin-page.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-notices.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-scan-policy.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-rule-result.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-submission-scanner.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-zip-scanner.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-submission-admin-page.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-reference-admin-page.php';
require_once NWPCM_PLUGIN_DIR . 'includes/class-nwpcm-plugin.php';

/**
 * メインインスタンスを取得する。
 *
 * @return NWPCM_Plugin
 */
function nwpcm() {
	return NWPCM_Plugin::instance();
}

// プラグインを起動する（フック登録のみ。重い処理はここでは行わない）。
nwpcm();

// 有効化 / 無効化フック（WP-Cron 予約の登録・解除）。
register_activation_hook( __FILE__, array( 'NWPCM_Plugin', 'on_activate' ) );
register_deactivation_hook( __FILE__, array( 'NWPCM_Plugin', 'on_deactivate' ) );
