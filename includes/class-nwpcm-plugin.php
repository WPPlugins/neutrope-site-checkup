<?php
/**
 * プラグイン本体（オーケストレータ）。
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * プラグイン本体。
 */
class NWPCM_Plugin {

	/**
	 * 1 日 1 回の診断 Cron フック名。
	 */
	const CRON_HOOK = 'nwpcm_daily_scan';

	/**
	 * シングルトンインスタンス。
	 *
	 * @var NWPCM_Plugin|null
	 */
	private static $instance = null;

	/**
	 * リポジトリ。
	 *
	 * @var NWPCM_Repository
	 */
	private $repository;

	/**
	 * スキャナ。
	 *
	 * @var NWPCM_Scanner
	 */
	private $scanner;

	/**
	 * 管理ページ。
	 *
	 * @var NWPCM_Admin_Page
	 */
	private $admin_page;

	/**
	 * Review Guard 管理ページ。
	 *
	 * @var NWPCM_Submission_Admin_Page
	 */
	private $submission_admin_page;

	/** @var NWPCM_Reference_Admin_Page Manual offline reference management. */
	private $reference_admin_page;

	/**
	 * 通知。
	 *
	 * @var NWPCM_Notices
	 */
	private $notices;

	/**
	 * メール通知。
	 *
	 * @var NWPCM_Email_Notifier
	 */
	private $email_notifier;

	/**
	 * インスタンスを取得する。
	 *
	 * @return NWPCM_Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * コンストラクタ。各コンポーネントを生成し、フックを登録する。
	 */
	private function __construct() {
		$this->repository            = new NWPCM_Repository();
		$this->scanner               = new NWPCM_Scanner();
		$this->email_notifier        = new NWPCM_Email_Notifier();
		$this->admin_page            = new NWPCM_Admin_Page( $this->repository, $this->scanner, $this->email_notifier );
		$this->submission_admin_page = new NWPCM_Submission_Admin_Page( new NWPCM_Submission_Scanner(), new NWPCM_Zip_Scanner() );
		$this->reference_admin_page  = new NWPCM_Reference_Admin_Page();
		$this->notices               = new NWPCM_Notices( $this->repository );

		$this->register_hooks();
	}

	/**
	 * フックを登録する。
	 *
	 * @return void
	 */
	private function register_hooks() {
		// 管理メニュー & アセット。
		add_action( 'admin_menu', array( $this->admin_page, 'register_menu' ) );
		add_action( 'admin_menu', array( $this->submission_admin_page, 'register_menu' ) );
		add_action( 'admin_menu', array( $this->reference_admin_page, 'register_menu' ) );
		add_action( 'network_admin_menu', array( $this->reference_admin_page, 'register_network_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this->admin_page, 'enqueue_assets' ) );
		add_action( 'admin_enqueue_scripts', array( $this->submission_admin_page, 'enqueue_assets' ) );

		// 手動再診断（admin-post）。
		add_action( 'admin_post_' . NWPCM_Admin_Page::ACTION_RESCAN, array( $this->admin_page, 'handle_rescan' ) );
		add_action( 'admin_post_' . NWPCM_Submission_Admin_Page::ACTION_SCAN, array( $this->submission_admin_page, 'handle_scan' ) );
		add_action( 'admin_post_' . NWPCM_Reference_Admin_Page::ACTION, array( $this->reference_admin_page, 'handle_import' ) );

		// 管理通知（キャッシュ済み結果を読むだけ）。
		add_action( 'admin_notices', array( $this->notices, 'maybe_render' ) );

		// WP-Cron による定期診断。
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( 'init', array( $this, 'ensure_network_schedule' ) );
		add_action( 'wp_initialize_site', array( $this, 'initialize_network_site' ), 200 );
	}

	/**
	 * WP-Cron から呼ばれる定期診断。
	 *
	 * @return void
	 */
	public function run_scheduled_scan() {
		$result = null;
		try {
			$result = $this->scanner->run_scan( true );
			$this->repository->save_result( $result );
		} catch ( Throwable $e ) {
			unset( $e );
		}

		// 診断結果に問題があれば管理者へメール通知する（内部で例外を握りつぶす）。
		if ( is_array( $result ) ) {
			$this->email_notifier->maybe_notify( $result );
		}
	}

	/**
	 * リポジトリを取得する。
	 *
	 * @return NWPCM_Repository
	 */
	public function get_repository() {
		return $this->repository;
	}

	/**
	 * スキャナを取得する。
	 *
	 * @return NWPCM_Scanner
	 */
	public function get_scanner() {
		return $this->scanner;
	}

	/**
	 * 有効化時: 1 日 1 回の診断 Cron を予約する。
	 *
	 * @return void
	 */
	public static function on_activate( $network_wide = false ) {
		if ( is_multisite() && $network_wide ) {
			self::each_network_site( array( __CLASS__, 'schedule_current_site' ) );
			return;
		}
		self::schedule_current_site();
	}

	/** Register only a missing event; preserve existing timestamps and histories. */
	public static function schedule_current_site() {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	/**
	 * 無効化時: 予約済みの診断 Cron を解除する。
	 *
	 * @return void
	 */
	public static function on_deactivate( $network_wide = false ) {
		if ( is_multisite() && $network_wide ) {
			self::each_network_site( array( __CLASS__, 'unschedule_current_site' ) );
			return;
		}
		self::unschedule_current_site();
	}

	/** Remove this plugin's schedule only, retaining all stored results and settings. */
	public static function unschedule_current_site() {
		$timestamp = wp_next_scheduled( self::CRON_HOOK );
		if ( $timestamp ) {
			wp_unschedule_event( $timestamp, self::CRON_HOOK );
		}
		wp_clear_scheduled_hook( self::CRON_HOOK );
	}

	/** Activation/deactivation only: enumerate this network in bounded pages. */
	private static function each_network_site( $callback ) {
		$offset = 0;
		do {
			$ids = get_sites( array( 'network_id' => get_current_network_id(), 'fields' => 'ids', 'number' => 100, 'offset' => $offset, 'orderby' => 'id', 'order' => 'ASC' ) );
			foreach ( $ids as $id ) {
				switch_to_blog( (int) $id );
				try { call_user_func( $callback ); } finally { restore_current_blog(); }
			}
			$offset += count( $ids );
		} while ( 100 === count( $ids ) );
	}

	/** Repair missing schedules after an in-place network upgrade, current site only. */
	public function ensure_network_schedule() {
		if ( ! is_multisite() ) { return; }
		$active = get_network_option( get_current_network_id(), 'active_sitewide_plugins', array() );
		if ( isset( $active[ NWPCM_PLUGIN_BASENAME ] ) ) { self::schedule_current_site(); }
	}

	/** Sites created after network activation also receive their own daily event. */
	public function initialize_network_site( $site ) {
		$active = get_network_option( (int) $site->network_id, 'active_sitewide_plugins', array() );
		if ( ! isset( $active[ NWPCM_PLUGIN_BASENAME ] ) ) { return; }
		switch_to_blog( (int) $site->blog_id );
		try { self::schedule_current_site(); } finally { restore_current_blog(); }
	}
}
