<?php
/**
 * 管理画面ページ（ツール > Compatibility Monitor）。
 *
 * - 表示は前回のキャッシュ済み診断結果を読むだけ（重い処理はしない）。
 * - 「今すぐ再診断」は admin-post 経由で nonce / capability を検証してから実行する。
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * 管理画面ページ。
 */
class NWPCM_Admin_Page {

	/**
	 * メニュースラッグ。
	 */
	const MENU_SLUG = 'nwpcm-compatibility-monitor';

	/**
	 * アクセスに必要な権限。
	 */
	const CAPABILITY = 'manage_options';

	/**
	 * 再診断の admin-post アクション名。
	 */
	const ACTION_RESCAN = 'nwpcm_rescan';

	/**
	 * 再診断 nonce のアクション名。
	 */
	const NONCE_ACTION = 'nwpcm_rescan_action';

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
	 * メール通知。
	 *
	 * @var NWPCM_Email_Notifier
	 */
	private $email_notifier;

	/**
	 * add_management_page が返すフックサフィックス。
	 *
	 * @var string
	 */
	private $hook_suffix = '';

	/**
	 * コンストラクタ。
	 *
	 * @param NWPCM_Repository     $repository     リポジトリ。
	 * @param NWPCM_Scanner        $scanner        スキャナ。
	 * @param NWPCM_Email_Notifier $email_notifier メール通知。
	 */
	public function __construct( NWPCM_Repository $repository, NWPCM_Scanner $scanner, NWPCM_Email_Notifier $email_notifier ) {
		$this->repository     = $repository;
		$this->scanner        = $scanner;
		$this->email_notifier = $email_notifier;
	}

	/**
	 * ステータスキーに対応する日本語ラベルを返す。
	 *
	 * @param string $status ステータスキー。
	 * @return string
	 */
	public static function status_label( $status ) {
		$labels = array(
			NWPCM_Scanner::STATUS_OK          => 'OK',
			NWPCM_Scanner::STATUS_CAUTION     => __( 'Caution', 'neutrope-site-checkup' ),
			NWPCM_Scanner::STATUS_NEEDS_CHECK => __( 'Needs review', 'neutrope-site-checkup' ),
			NWPCM_Scanner::STATUS_DANGER      => __( 'Critical', 'neutrope-site-checkup' ),
		);
		return isset( $labels[ $status ] ) ? $labels[ $status ] : (string) $status;
	}

	/**
	 * ベンダーキーに対応する日本語ラベルを返す。
	 *
	 * @param bool $is_first_party 自社製かどうか。
	 * @return string
	 */
	public static function vendor_label( $is_first_party ) {
		return $is_first_party ? __( 'First party', 'neutrope-site-checkup' ) : __( 'Third party', 'neutrope-site-checkup' );
	}

	/**
	 * 管理メニューを登録する（ツール配下）。
	 *
	 * @return void
	 */
	public function register_menu() {
		$this->hook_suffix = add_management_page(
			__( 'Compatibility Monitor', 'neutrope-site-checkup' ),
			__( 'Compatibility Monitor', 'neutrope-site-checkup' ),
			self::CAPABILITY,
			self::MENU_SLUG,
			array( $this, 'render' )
		);
	}

	/**
	 * 当ページでのみ CSS を読み込む。
	 *
	 * @param string $hook_suffix 現在の管理画面フックサフィックス。
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( '' === $this->hook_suffix || $hook_suffix !== $this->hook_suffix ) {
			return;
		}
		wp_enqueue_style(
			'nwpcm-admin',
			NWPCM_PLUGIN_URL . 'assets/admin.css',
			array(),
			NWPCM_VERSION
		);
	}

	/**
	 * 「今すぐ再診断」を処理する（admin-post ハンドラ）。
	 *
	 * @return void
	 */
	public function handle_rescan() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'neutrope-site-checkup' ) );
		}
		check_admin_referer( self::NONCE_ACTION );

		$status = 'done';
		$result = null;
		try {
			$result = $this->scanner->run_scan( true );
			$this->repository->save_result( $result );
		} catch ( Throwable $e ) {
			// 外部通信失敗などでも管理画面を止めず、エラー通知のみ返す。
			$status = 'error';
			unset( $e );
		}

		// 診断結果に問題があれば管理者へメール通知する（内部で例外を握りつぶす）。
		if ( is_array( $result ) ) {
			$this->email_notifier->maybe_notify( $result );
		}

		$redirect = add_query_arg(
			array(
				'page'          => self::MENU_SLUG,
				'nwpcm_scanned' => $status,
			),
			admin_url( 'tools.php' )
		);
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * ページを描画する。前回のキャッシュ済み結果を表示する。
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'neutrope-site-checkup' ) );
		}

		$result    = $this->repository->get_result();
		$generated = ( $result && isset( $result['generated_at'] ) ) ? (int) $result['generated_at'] : 0;

		echo '<div class="wrap nwpcm-wrap">';
		echo '<h1>' . esc_html__( 'Neutrope Site Checkup', 'neutrope-site-checkup' ) . '</h1>';

		$this->render_scan_notice();

		// 環境情報 / メール通知情報 + 再診断ボタン。
		echo '<div class="nwpcm-toolbar">';
		echo '<div class="nwpcm-toolbar-info">';

		// 環境情報。
		echo '<div class="nwpcm-env">';
		echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'WordPress', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( get_bloginfo( 'version' ) ) . '</span>';
		echo '<span class="nwpcm-env-item"><strong>PHP:</strong> ' . esc_html( PHP_VERSION ) . '</span>';
		if ( $generated > 0 ) {
			echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'Last scan', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( $this->format_time( $generated ) ) . '</span>';
		} else {
			echo '<span class="nwpcm-env-item nwpcm-muted">' . esc_html__( 'No scan has been run yet.', 'neutrope-site-checkup' ) . '</span>';
		}
		echo '</div>';

		// メール通知情報。
		$this->render_email_info();

		echo '</div>'; // .nwpcm-toolbar-info

		// 再診断フォーム。
		echo '<div class="nwpcm-rescan">';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="nwpcm-rescan-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION_RESCAN ) . '" />';
		wp_nonce_field( self::NONCE_ACTION );
		echo '<button type="submit" class="button button-primary">' . esc_html__( 'Scan now', 'neutrope-site-checkup' ) . '</button>';
		echo '</form>';
		echo '<p class="nwpcm-rescan-help description">' . esc_html__( 'Administrators will be notified by email when needed.', 'neutrope-site-checkup' ) . '</p>';
		echo '</div>'; // .nwpcm-rescan

		echo '</div>'; // .nwpcm-toolbar

		if ( ! $result ) {
			echo '<p class="nwpcm-empty">' . esc_html__( 'No scan results. Select Scan now to begin.', 'neutrope-site-checkup' ) . '</p>';
			echo '</div>'; // .wrap
			return;
		}

		$this->render_summary( $result );
		$this->render_plugins_table( $result );
		$this->render_themes( $result );

		echo '</div>'; // .wrap
	}

	/**
	 * 再診断実行後のお知らせを描画する。
	 *
	 * @return void
	 */
	private function render_scan_notice() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- 表示専用フラグの読み取りのみ。
		if ( ! isset( $_GET['nwpcm_scanned'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- 表示専用フラグの読み取りのみ。
		$scanned = sanitize_key( wp_unslash( $_GET['nwpcm_scanned'] ) );

		if ( 'done' === $scanned ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Scan completed.', 'neutrope-site-checkup' ) . '</p></div>';
		} elseif ( 'error' === $scanned ) {
			echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__( 'The scan failed. Previous results are displayed.', 'neutrope-site-checkup' ) . '</p></div>';
		}
	}

	/**
	 * メール通知の状態（有効/無効・通知先・最終通知日時）を描画する。
	 *
	 * @return void
	 */
	private function render_email_info() {
		$enabled             = $this->email_notifier->is_enabled();
		$include_needs_check = $this->email_notifier->include_needs_check();
		$max_items           = $this->email_notifier->get_max_items_per_section();
		$recipients          = $this->email_notifier->get_recipients();
		$last_notice         = $this->email_notifier->get_last_notice();
		$last_sent           = isset( $last_notice['sent_at'] ) ? (int) $last_notice['sent_at'] : 0;

		echo '<div class="nwpcm-env nwpcm-email-info">';

		$state_label = $enabled ? __( 'Enabled', 'neutrope-site-checkup' ) : __( 'Disabled', 'neutrope-site-checkup' );
		echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'Email notifications', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( $state_label ) . '</span>';

		$needs_label = $include_needs_check ? __( 'Included', 'neutrope-site-checkup' ) : __( 'Excluded', 'neutrope-site-checkup' );
		echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'Needs-review email', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( $needs_label ) . '</span>';
		echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'Email item limit', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( (string) $max_items ) . esc_html__( ' items per section', 'neutrope-site-checkup' ) . '</span>';

		$recipient_label = ! empty( $recipients ) ? implode( ', ', $recipients ) : __( '(No recipients)', 'neutrope-site-checkup' );
		echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'Recipients', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( $recipient_label ) . '</span>';

		if ( $last_sent > 0 ) {
			echo '<span class="nwpcm-env-item"><strong>' . esc_html__( 'Last notification', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( $this->format_time( $last_sent ) ) . '</span>';
		} else {
			echo '<span class="nwpcm-env-item nwpcm-muted">' . esc_html__( 'Last notification: none', 'neutrope-site-checkup' ) . '</span>';
		}

		echo '</div>';
	}

	/**
	 * ステータス集計カードを描画する。
	 *
	 * @param array $result 診断結果。
	 * @return void
	 */
	private function render_summary( $result ) {
		$summary = isset( $result['summary'] ) && is_array( $result['summary'] ) ? $result['summary'] : array();
		$order   = array(
			NWPCM_Scanner::STATUS_DANGER,
			NWPCM_Scanner::STATUS_NEEDS_CHECK,
			NWPCM_Scanner::STATUS_CAUTION,
			NWPCM_Scanner::STATUS_OK,
		);

		echo '<div class="nwpcm-summary">';
		foreach ( $order as $status ) {
			$count = isset( $summary[ $status ] ) ? (int) $summary[ $status ] : 0;
			echo '<div class="nwpcm-summary-card nwpcm-status-' . esc_attr( $status ) . '">';
			echo '<span class="nwpcm-summary-count">' . esc_html( (string) $count ) . '</span>';
			echo '<span class="nwpcm-summary-label">' . esc_html( self::status_label( $status ) ) . '</span>';
			echo '</div>';
		}
		echo '</div>';
	}

	/**
	 * プラグイン一覧テーブルを描画する。
	 *
	 * @param array $result 診断結果。
	 * @return void
	 */
	private function render_plugins_table( $result ) {
		$plugins = isset( $result['plugins'] ) && is_array( $result['plugins'] ) ? $result['plugins'] : array();

		echo '<h2 id="nwpcm-plugins-heading">' . esc_html__( 'Installed plugins', 'neutrope-site-checkup' ) . '</h2>';

		if ( empty( $plugins ) ) {
			echo '<p>' . esc_html__( 'No plugins found.', 'neutrope-site-checkup' ) . '</p>';
			return;
		}

		$cols = array(
			__( 'Status', 'neutrope-site-checkup' ),
			__( 'Origin', 'neutrope-site-checkup' ),
			__( 'Plugin', 'neutrope-site-checkup' ),
			__( 'Version', 'neutrope-site-checkup' ),
			__( 'Requires WP', 'neutrope-site-checkup' ),
			__( 'Requires PHP', 'neutrope-site-checkup' ),
			__( 'Update URI', 'neutrope-site-checkup' ),
			__( 'State', 'neutrope-site-checkup' ),
			__( 'Notes', 'neutrope-site-checkup' ),
		);

		echo '<div class="nwpcm-table-scroll" role="region" aria-labelledby="nwpcm-plugins-heading" tabindex="0">';
		echo '<table class="widefat striped nwpcm-table">';
		echo '<thead><tr>';
		foreach ( $cols as $col ) {
			echo '<th>' . esc_html( $col ) . '</th>';
		}
		echo '</tr></thead><tbody>';

		foreach ( $plugins as $plugin ) {
			$this->render_plugin_row( $plugin );
		}

		echo '</tbody></table></div>';
	}

	/**
	 * プラグイン 1 行を描画する。
	 *
	 * @param array $plugin 行データ。
	 * @return void
	 */
	private function render_plugin_row( $plugin ) {
		$status         = isset( $plugin['status'] ) ? (string) $plugin['status'] : NWPCM_Scanner::STATUS_OK;
		$name           = isset( $plugin['name'] ) ? (string) $plugin['name'] : '';
		$version        = isset( $plugin['version'] ) ? (string) $plugin['version'] : '';
		$requires_wp    = isset( $plugin['requires_wp'] ) ? (string) $plugin['requires_wp'] : '';
		$requires_php   = isset( $plugin['requires_php'] ) ? (string) $plugin['requires_php'] : '';
		$update_uri     = isset( $plugin['update_uri'] ) ? (string) $plugin['update_uri'] : '';
		$is_active      = ! empty( $plugin['active'] );
		$has_update     = ! empty( $plugin['has_update'] );
		$new_version    = isset( $plugin['new_version'] ) ? (string) $plugin['new_version'] : '';
		$reasons        = isset( $plugin['reasons'] ) && is_array( $plugin['reasons'] ) ? $plugin['reasons'] : array();
		$is_first_party = ! empty( $plugin['is_first_party'] );

		echo '<tr>';

		// ステータス。
		echo '<td><span class="nwpcm-badge nwpcm-status-' . esc_attr( $status ) . '">' . esc_html( self::status_label( $status ) ) . '</span></td>';

		// 自社 / 外部。
		echo '<td><span class="nwpcm-vendor-badge nwpcm-vendor-' . esc_attr( $is_first_party ? 'first_party' : 'third_party' ) . '">' . esc_html( self::vendor_label( $is_first_party ) ) . '</span></td>';

		// プラグイン名。
		echo '<td class="nwpcm-plugin-name">' . esc_html( '' !== $name ? $name : '—' ) . '</td>';

		// バージョン（更新がある場合は新バージョンも併記）。各構成要素は個別にエスケープ済み。
		$version_cell = esc_html( '' !== $version ? $version : '—' );
		if ( $has_update && '' !== $new_version ) {
			$version_cell .= ' <span class="nwpcm-update-arrow">&rarr; ' . esc_html( $new_version ) . '</span>';
		}
		echo '<td>' . $version_cell . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- 各部分は上で esc_html 済み。

		// Requires WP / PHP。
		echo '<td>' . esc_html( '' !== $requires_wp ? $requires_wp : '—' ) . '</td>';
		echo '<td>' . esc_html( '' !== $requires_php ? $requires_php : '—' ) . '</td>';

		// Update URI。
		if ( '' !== $update_uri ) {
			echo '<td class="nwpcm-update-uri"><code>' . esc_html( $update_uri ) . '</code></td>';
		} else {
			echo '<td class="nwpcm-muted">—</td>';
		}

		// 有効 / 無効。
		if ( $is_active ) {
			echo '<td><span class="nwpcm-active">' . esc_html__( 'Enabled', 'neutrope-site-checkup' ) . '</span></td>';
		} else {
			echo '<td><span class="nwpcm-muted">' . esc_html__( 'Disabled', 'neutrope-site-checkup' ) . '</span></td>';
		}

		// 備考（判定理由）。
		echo '<td class="nwpcm-reasons">';
		if ( ! empty( $reasons ) ) {
			echo '<ul>';
			foreach ( $reasons as $reason ) {
				echo '<li>' . esc_html( NWPCM_I18n::stored_text( (string) $reason ) ) . '</li>';
			}
			echo '</ul>';
		} else {
			echo '—';
		}
		echo '</td>';

		echo '</tr>';
	}

	/**
	 * テーマ情報テーブルを描画する。
	 *
	 * @param array $result 診断結果。
	 * @return void
	 */
	private function render_themes( $result ) {
		$themes  = isset( $result['themes'] ) && is_array( $result['themes'] ) ? $result['themes'] : array();
		$current = isset( $themes['current'] ) && is_array( $themes['current'] ) ? $themes['current'] : null;

		echo '<h2 id="nwpcm-themes-heading">' . esc_html__( 'Theme', 'neutrope-site-checkup' ) . '</h2>';

		if ( ! $current ) {
			echo '<p>' . esc_html__( 'Theme information is unavailable.', 'neutrope-site-checkup' ) . '</p>';
			return;
		}

		$is_child = ! empty( $themes['is_child'] );
		$parent   = isset( $themes['parent'] ) && is_array( $themes['parent'] ) ? $themes['parent'] : null;

		$cols = array(
			__( 'Role', 'neutrope-site-checkup' ),
			__( 'Status', 'neutrope-site-checkup' ),
			__( 'Origin', 'neutrope-site-checkup' ),
			__( 'Theme', 'neutrope-site-checkup' ),
			__( 'Version', 'neutrope-site-checkup' ),
			__( 'Requires WP', 'neutrope-site-checkup' ),
			__( 'Requires PHP', 'neutrope-site-checkup' ),
			__( 'Directory', 'neutrope-site-checkup' ),
			__( 'Notes', 'neutrope-site-checkup' ),
		);

		echo '<div class="nwpcm-table-scroll" role="region" aria-labelledby="nwpcm-themes-heading" tabindex="0">';
		echo '<table class="widefat striped nwpcm-table nwpcm-theme-table">';
		echo '<thead><tr>';
		foreach ( $cols as $col ) {
			echo '<th>' . esc_html( $col ) . '</th>';
		}
		echo '</tr></thead><tbody>';

		$active_label = $is_child
			? __( 'Active child theme', 'neutrope-site-checkup' )
			: __( 'Active theme', 'neutrope-site-checkup' );
		$this->render_theme_row( $active_label, $current );

		if ( $is_child && $parent ) {
			$this->render_theme_row( __( 'Parent theme', 'neutrope-site-checkup' ), $parent );
		}

		echo '</tbody></table></div>';

		if ( ! $is_child ) {
			echo '<p class="nwpcm-muted">' . esc_html__( 'No child theme is in use.', 'neutrope-site-checkup' ) . '</p>';
		}
	}

	/**
	 * テーマ 1 行を描画する。
	 *
	 * @param string $label 区分ラベル。
	 * @param array  $theme テーマ配列。
	 * @return void
	 */
	private function render_theme_row( $label, $theme ) {
		$name           = isset( $theme['name'] ) ? (string) $theme['name'] : '';
		$version        = isset( $theme['version'] ) ? (string) $theme['version'] : '';
		$requires_wp    = isset( $theme['requires_wp'] ) ? (string) $theme['requires_wp'] : '';
		$requires_php   = isset( $theme['requires_php'] ) ? (string) $theme['requires_php'] : '';
		$stylesheet     = isset( $theme['stylesheet'] ) ? (string) $theme['stylesheet'] : '';
		$status         = isset( $theme['status'] ) ? (string) $theme['status'] : NWPCM_Scanner::STATUS_OK;
		$is_first_party = ! empty( $theme['is_first_party'] );
		$has_update     = ! empty( $theme['has_update'] );
		$new_version    = isset( $theme['new_version'] ) ? (string) $theme['new_version'] : '';
		$reasons        = isset( $theme['reasons'] ) && is_array( $theme['reasons'] ) ? $theme['reasons'] : array();

		echo '<tr>';
		echo '<td>' . esc_html( $label ) . '</td>';
		echo '<td><span class="nwpcm-badge nwpcm-status-' . esc_attr( $status ) . '">' . esc_html( self::status_label( $status ) ) . '</span></td>';
		echo '<td><span class="nwpcm-vendor-badge nwpcm-vendor-' . esc_attr( $is_first_party ? 'first_party' : 'third_party' ) . '">' . esc_html( self::vendor_label( $is_first_party ) ) . '</span></td>';
		echo '<td>' . esc_html( '' !== $name ? $name : '—' ) . '</td>';
		$version_cell = esc_html( '' !== $version ? $version : '—' );
		if ( $has_update && '' !== $new_version ) {
			$version_cell .= ' <span class="nwpcm-update-arrow">&rarr; ' . esc_html( $new_version ) . '</span>';
		}
		echo '<td>' . $version_cell . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- 各部分は上で esc_html 済み。
		echo '<td>' . esc_html( '' !== $requires_wp ? $requires_wp : '—' ) . '</td>';
		echo '<td>' . esc_html( '' !== $requires_php ? $requires_php : '—' ) . '</td>';
		echo '<td><code>' . esc_html( '' !== $stylesheet ? $stylesheet : '—' ) . '</code></td>';
		echo '<td class="nwpcm-reasons">';
		if ( ! empty( $reasons ) ) {
			echo '<ul>';
			foreach ( $reasons as $reason ) {
				echo '<li>' . esc_html( NWPCM_I18n::stored_text( (string) $reason ) ) . '</li>';
			}
			echo '</ul>';
		} else {
			echo '—';
		}
		echo '</td>';
		echo '</tr>';
	}

	/**
	 * タイムスタンプをサイト設定の書式・タイムゾーンで整形する。
	 *
	 * @param int $timestamp UNIX タイムスタンプ。
	 * @return string
	 */
	private function format_time( $timestamp ) {
		$format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );
		if ( function_exists( 'wp_date' ) ) {
			return (string) wp_date( $format, $timestamp );
		}
		return (string) date_i18n( $format, $timestamp );
	}
}
