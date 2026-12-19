<?php
/**
 * Review Guard admin page.
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Admin page for WordPress.org Review Guard checks.
 */
class NWPCM_Submission_Admin_Page {

	const MENU_SLUG        = 'nwpcm-review-guard';
	const CAPABILITY       = 'manage_options';
	const ACTION_SCAN      = 'nwpcm_review_guard_scan';
	const NONCE_ACTION     = 'nwpcm_review_guard_scan_action';
	const OPTION_LAST_SCAN = 'nwpcm_last_submission_result';

	/**
	 * Source scanner.
	 *
	 * @var NWPCM_Submission_Scanner
	 */
	private $source_scanner;

	/**
	 * ZIP scanner.
	 *
	 * @var NWPCM_Zip_Scanner
	 */
	private $zip_scanner;

	/**
	 * Page hook suffix.
	 *
	 * @var string
	 */
	private $hook_suffix = '';

	/**
	 * Constructor.
	 *
	 * @param NWPCM_Submission_Scanner $source_scanner Source scanner.
	 * @param NWPCM_Zip_Scanner        $zip_scanner    ZIP scanner.
	 */
	public function __construct( NWPCM_Submission_Scanner $source_scanner, NWPCM_Zip_Scanner $zip_scanner ) {
		$this->source_scanner = $source_scanner;
		$this->zip_scanner    = $zip_scanner;
	}

	/**
	 * Register page under Tools.
	 *
	 * @return void
	 */
	public function register_menu() {
		$this->hook_suffix = add_management_page(
			__( 'Review Guard', 'neutrope-site-checkup' ),
			__( 'Review Guard', 'neutrope-site-checkup' ),
			'update_plugins',
			self::MENU_SLUG,
			array( $this, 'render' )
		);
	}

	/**
	 * Enqueue assets only for this page.
	 *
	 * @param string $hook_suffix Hook suffix.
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
	 * Handle manual Review Guard scan.
	 *
	 * @return void
	 */
	public function handle_scan() {
		if ( ! NWPCM_Scan_Policy::allowed() ) {
			wp_die( esc_html( __( 'You do not have permission to perform this action.', 'neutrope-site-checkup' ) ) );
		}
		if ( 'POST' !== ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) { wp_die( esc_html__( 'POST required.', 'neutrope-site-checkup' ) ); }
		check_admin_referer( self::NONCE_ACTION );

		$target_path = isset( $_POST['target_path'] ) && is_string( $_POST['target_path'] ) ? sanitize_text_field( wp_unslash( $_POST['target_path'] ) ) : '';
		$zip_path    = isset( $_POST['zip_path'] ) && is_string( $_POST['zip_path'] ) ? sanitize_text_field( wp_unslash( $_POST['zip_path'] ) ) : '';
		$plugin_slug = isset( $_POST['plugin_slug'] ) && is_string( $_POST['plugin_slug'] ) ? sanitize_key( wp_unslash( $_POST['plugin_slug'] ) ) : '';
		$status      = 'done';

		$lock = (int) get_option( 'nwpcm_submission_lock', 0 );
		if ( $lock && time() - $lock > 60 ) { delete_option( 'nwpcm_submission_lock' ); }
		if ( ! add_option( 'nwpcm_submission_lock', time(), '', false ) ) { wp_die( esc_html__( 'Scan already running', 'neutrope-site-checkup' ) ); }
		update_option( 'nwpcm_submission_failure', time(), false );
		try {
			$result = $this->run_scan( $target_path, $zip_path, $plugin_slug );
			if ( 'failed' === $result['status'] ) {
				update_option( 'nwpcm_submission_failure', time(), false );
				$status = 'error';
			} else {
				update_option( self::OPTION_LAST_SCAN, $result, false );
				delete_option( 'nwpcm_submission_failure' );
			}
		} catch ( Throwable $e ) {
			$status = 'error';
			update_option( 'nwpcm_submission_failure', time(), false );
			unset( $e );
		} finally {
			delete_option( 'nwpcm_submission_lock' );
		}

		$redirect = add_query_arg(
			array(
				'page'                => self::MENU_SLUG,
				'nwpcm_review_guard'  => $status,
			),
			admin_url( 'tools.php' )
		);
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Run combined scan.
	 *
	 * @param string $target_path Target source path.
	 * @param string $zip_path ZIP path.
	 * @param string $plugin_slug Expected plugin slug.
	 * @return array
	 */
	private function run_scan( $target_path, $zip_path, $plugin_slug ) {
		$source = $this->source_scanner->run_scan( $target_path );
		$zip    = $this->zip_scanner->run_scan( $zip_path, $plugin_slug );
		$items  = array_merge( (array) $source['results'], (array) $zip['results'] );

		$summary = array(
			NWPCM_Rule_Result::SEVERITY_ERROR   => 0,
			NWPCM_Rule_Result::SEVERITY_WARNING => 0,
			NWPCM_Rule_Result::SEVERITY_INFO    => 0,
		);
		foreach ( $items as $item ) {
			$severity = isset( $item['severity'] ) ? $item['severity'] : NWPCM_Rule_Result::SEVERITY_WARNING;
			if ( isset( $summary[ $severity ] ) ) {
				$summary[ $severity ]++;
			}
		}

		return array(
			'status' => 'failed' === $source['status'] ? 'failed' : ( 'complete' !== $source['status'] || ! in_array( $zip['status'], array( 'complete', 'not_scanned' ), true ) ? 'partial' : 'complete' ),
			'scan_id' => $source['scan_id'],
			'privacy_version' => 1,
			'generated_at' => time(),
			'target_path'  => isset( $source['target_path'] ) ? (string) $source['target_path'] : '',
			'zip_path'     => isset( $zip['zip_path'] ) ? (string) $zip['zip_path'] : '',
			'plugin_slug'  => $plugin_slug,
			'source'       => $source,
			'zip'          => $zip,
			'summary'      => $summary,
			'results'      => $items,
		);
	}

	/**
	 * Render page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! NWPCM_Scan_Policy::allowed() ) {
			wp_die( esc_html( __( 'You do not have permission to access this page.', 'neutrope-site-checkup' ) ) );
		}

		$result = get_option( self::OPTION_LAST_SCAN, array() );
		if ( ! is_array( $result ) ) {
			$result = array();
		}

		if ( empty( $result['privacy_version'] ) && ! empty( $result ) ) {
			$result = NWPCM_Scan_Policy::sanitize_result( $result );
			$result['privacy_version'] = 1;
			update_option( self::OPTION_LAST_SCAN, $result, false );
		}
		echo '<div class="wrap nwpcm-wrap">';
		echo '<h1>' . esc_html__( 'Neutrope Review Guard', 'neutrope-site-checkup' ) . '</h1>';
		echo '<p class="description">' . esc_html__( 'Manually inspect review-policy signals such as trialware wording, short prefixes, raw request input and ZIP structure before WordPress.org submission. This does not run on login or ordinary page loads.', 'neutrope-site-checkup' ) . '</p>';
		$this->render_notice();
		$this->render_form( $result );
		$this->render_result( $result );
		echo '</div>';
	}

	/**
	 * Render scan status notice.
	 *
	 * @return void
	 */
	private function render_notice() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only status flag.
		if ( empty( $_GET['nwpcm_review_guard'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only status flag.
		$status = sanitize_key( wp_unslash( $_GET['nwpcm_review_guard'] ) );
		if ( 'done' === $status ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Review Guard attempt saved. Check status and coverage below.', 'neutrope-site-checkup' ) . '</p></div>';
		} elseif ( 'error' === $status ) {
			echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__( 'Review Guard scan failed. Previous results are shown if available.', 'neutrope-site-checkup' ) . '</p></div>';
		}
	}

	/**
	 * Render scan form.
	 *
	 * @param array $result Last result.
	 * @return void
	 */
	private function render_form( $result ) {
		$target_path = WP_PLUGIN_DIR;
		$zip_path = '';
		$plugin_slug = ! empty( $result['plugin_slug'] ) ? (string) $result['plugin_slug'] : '';

		echo '<div class="nwpcm-card">';
		echo '<h2>' . esc_html__( 'Run Review Guard', 'neutrope-site-checkup' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION_SCAN ) . '" />';
		wp_nonce_field( self::NONCE_ACTION );
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="nwpcm-target-path">' . esc_html__( 'Target source path', 'neutrope-site-checkup' ) . '</label></th><td><input id="nwpcm-target-path" class="regular-text code" type="text" name="target_path" value="' . esc_attr( $target_path ) . '" /><p class="description">' . esc_html__( 'Only plugin directories under WP_PLUGIN_DIR are allowed.', 'neutrope-site-checkup' ) . '</p></td></tr>';
		echo '<tr><th scope="row"><label for="nwpcm-zip-path">' . esc_html__( 'ZIP path', 'neutrope-site-checkup' ) . '</label></th><td><input id="nwpcm-zip-path" class="regular-text code" type="text" name="zip_path" value="' . esc_attr( $zip_path ) . '" /><p class="description">' . esc_html__( 'Optional ZIP inside WP_PLUGIN_DIR; metadata only, never extracted.', 'neutrope-site-checkup' ) . '</p></td></tr>';
		echo '<tr><th scope="row"><label for="nwpcm-plugin-slug">' . esc_html__( 'Expected plugin slug', 'neutrope-site-checkup' ) . '</label></th><td><input id="nwpcm-plugin-slug" class="regular-text code" type="text" name="plugin_slug" value="' . esc_attr( $plugin_slug ) . '" /><p class="description">' . esc_html__( 'Optional. Used to validate ZIP root folder.', 'neutrope-site-checkup' ) . '</p></td></tr>';
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary">' . esc_html__( 'Run Review Guard', 'neutrope-site-checkup' ) . '</button></p>';
		echo '</form>';
		echo '</div>';
	}

	/**
	 * Render scan result.
	 *
	 * @param array $result Last result.
	 * @return void
	 */
	private function render_result( $result ) {
		if ( empty( $result ) ) {
			echo '<p class="nwpcm-empty">' . esc_html__( 'Review Guard has not been run yet.', 'neutrope-site-checkup' ) . '</p>';
			return;
		}

		$summary = isset( $result['summary'] ) && is_array( $result['summary'] ) ? $result['summary'] : array();
		$items   = isset( $result['results'] ) && is_array( $result['results'] ) ? $result['results'] : array();
		echo '<h2 id="nwpcm-review-heading">' . esc_html__( 'Review Guard results', 'neutrope-site-checkup' ) . '</h2>';
		echo '<p>' . esc_html( __( 'Review-policy heuristics only. This is not a vulnerability scan or a safety guarantee.', 'neutrope-site-checkup' ) ) . '</p>';
		if ( get_option( 'nwpcm_submission_failure', 0 ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'Stale results: latest attempt failed.', 'neutrope-site-checkup' ) . '</p></div>';
		}
		if ( isset( $result['generated_at'] ) && time() - (int) $result['generated_at'] > 30 * DAY_IN_SECONDS ) { echo '<p>' . esc_html__( 'Stale: older than 30 days. Run another scan.', 'neutrope-site-checkup' ) . '</p>'; }
		$source = isset( $result['source'] ) ? $result['source'] : array();
		$meta = array(
			__( 'Status', 'neutrope-site-checkup' ) => NWPCM_I18n::stored_text( isset( $result['status'] ) ? $result['status'] : 'unknown (legacy)' ),
			__( 'Target', 'neutrope-site-checkup' ) => isset( $result['target_path'] ) && 0 === strpos( $result['target_path'], 'plugins/' ) ? $result['target_path'] : __( 'Legacy target (hidden)', 'neutrope-site-checkup' ),
			__( 'Scan ID', 'neutrope-site-checkup' ) => isset( $result['scan_id'] ) ? $result['scan_id'] : 'unknown',
			__( 'Scanner / Rules', 'neutrope-site-checkup' ) => ( isset( $source['scanner_version'] ) ? $source['scanner_version'] : '?' ) . ' / ' . ( isset( $source['rule_version'] ) ? $source['rule_version'] : '?' ),
			__( 'Inspected files', 'neutrope-site-checkup' ) => isset( $source['files_scanned'] ) ? $source['files_scanned'] : '?',
			__( 'Skipped reasons', 'neutrope-site-checkup' ) => isset( $source['skipped'] ) ? wp_json_encode( $source['skipped'] ) : '?',
			__( 'ZIP status', 'neutrope-site-checkup' ) => NWPCM_I18n::stored_text( isset( $result['zip']['status'] ) ? $result['zip']['status'] : 'unknown' ),
		);
		foreach ( $meta as $label => $value ) { echo '<p><strong>' . esc_html( $label ) . ':</strong> ' . esc_html( (string) $value ) . '</p>'; }
		echo '<p>' . esc_html__( 'Coverage: PHP, JS, CSS, TXT, MD, JSON. Excludes vendor, node_modules, build, dist, cache, logs and hidden development directories. Line-based checks may miss multiline or indirect behavior.', 'neutrope-site-checkup' ) . '</p>';

		if ( ! empty( $result['generated_at'] ) ) {
			echo '<p class="description">' . esc_html__( 'Last scan: ', 'neutrope-site-checkup' ) . esc_html( $this->format_time( (int) $result['generated_at'] ) ) . '</p>';
		}
		echo '<div class="nwpcm-summary">';
		foreach ( array( 'error' => __( 'Errors', 'neutrope-site-checkup' ), 'warning' => __( 'Warnings', 'neutrope-site-checkup' ), 'info' => __( 'Info', 'neutrope-site-checkup' ) ) as $severity => $label ) {
			$count = isset( $summary[ $severity ] ) ? (int) $summary[ $severity ] : 0;
			echo '<div class="nwpcm-summary-card nwpcm-review-' . esc_attr( $severity ) . '"><span class="nwpcm-summary-count">' . esc_html( (string) $count ) . '</span><span class="nwpcm-summary-label">' . esc_html( $label ) . '</span></div>';
		}
		echo '</div>';

		$rules = array();
		foreach ( $items as $item ) {
			$key = $item['rule'] . ' / ' . $item['severity'];
			$rules[ $key ] = isset( $rules[ $key ] ) ? $rules[ $key ] + 1 : 1;
		}
		ksort( $rules );
		echo '<details><summary>' . esc_html__( 'Rule counts', 'neutrope-site-checkup' ) . '</summary><ul>';
		foreach ( $rules as $key => $count ) { echo '<li>' . esc_html( $key . ': ' . $count ) . '</li>'; }
		echo '</ul></details>';
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filters.
		$severity_filter = isset( $_GET['severity'] ) && is_string( $_GET['severity'] ) ? sanitize_key( wp_unslash( $_GET['severity'] ) ) : '';
		$rule_filter = isset( $_GET['rule'] ) && is_string( $_GET['rule'] ) ? sanitize_text_field( wp_unslash( $_GET['rule'] ) ) : '';
		$page = isset( $_GET['result_page'] ) && is_string( $_GET['result_page'] ) ? max( 1, absint( wp_unslash( $_GET['result_page'] ) ) ) : 1;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		echo '<form method="get"><input type="hidden" name="page" value="' . esc_attr( self::MENU_SLUG ) . '"><label>' . esc_html__( 'Severity', 'neutrope-site-checkup' ) . '<select name="severity">';
		foreach ( array( '', 'error', 'warning', 'info' ) as $value ) { echo '<option value="' . esc_attr( $value ) . '" ' . selected( $severity_filter, $value, false ) . '>' . esc_html( '' === $value ? __( 'All', 'neutrope-site-checkup' ) : NWPCM_I18n::stored_text( $value ) ) . '</option>'; }
		echo '</select></label> <label>' . esc_html__( 'Rule', 'neutrope-site-checkup' ) . '<select name="rule"><option value="">' . esc_html__( 'All', 'neutrope-site-checkup' ) . '</option>';
		foreach ( array_unique( array_column( $items, 'rule' ) ) as $value ) { echo '<option value="' . esc_attr( $value ) . '" ' . selected( $rule_filter, $value, false ) . '>' . esc_html( $value ) . '</option>'; }
		echo '</select></label> <button class="button">' . esc_html__( 'Filter', 'neutrope-site-checkup' ) . '</button></form>';
		$items = array_values( array_filter( $items, static function ( $item ) use ( $severity_filter, $rule_filter ) {
			return ( '' === $severity_filter || $item['severity'] === $severity_filter ) && ( '' === $rule_filter || $item['rule'] === $rule_filter );
		} ) );
		$pages = max( 1, (int) ceil( count( $items ) / 50 ) );
		$page = min( $page, $pages );
		/* translators: 1: finding count, 2: current page, 3: total pages. */
		echo '<p>' . esc_html( sprintf( __( '%1$d findings; page %2$d / %3$d', 'neutrope-site-checkup' ), count( $items ), $page, $pages ) ) . '</p>';
		foreach ( array( $page - 1 => __( 'Previous', 'neutrope-site-checkup' ), $page + 1 => __( 'Next', 'neutrope-site-checkup' ) ) as $number => $label ) {
			if ( $number >= 1 && $number <= $pages ) {
				echo '<a class="button" href="' . esc_url( add_query_arg( array( 'page' => self::MENU_SLUG, 'severity' => $severity_filter, 'rule' => $rule_filter, 'result_page' => $number ), admin_url( 'tools.php' ) ) ) . '">' . esc_html( $label ) . '</a> ';
			}
		}
		$items = array_slice( $items, ( $page - 1 ) * 50, 50 );

		if ( empty( $items ) ) {
			echo '<p class="nwpcm-empty">' . esc_html__( 'No findings in inspected coverage. This does not prove safety.', 'neutrope-site-checkup' ) . '</p>';
			return;
		}

		echo '<div class="nwpcm-table-scroll" role="region" aria-labelledby="nwpcm-review-heading" tabindex="0">';
		echo '<table class="widefat striped nwpcm-table nwpcm-review-table"><thead><tr>';
		foreach ( array( __( 'Severity', 'neutrope-site-checkup' ), __( 'Rule', 'neutrope-site-checkup' ), __( 'File', 'neutrope-site-checkup' ), __( 'Line', 'neutrope-site-checkup' ), __( 'Message', 'neutrope-site-checkup' ), __( 'Suggestion', 'neutrope-site-checkup' ) ) as $col ) {
			echo '<th>' . esc_html( $col ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $items as $item ) {
			$this->render_result_row( $item );
		}
		echo '</tbody></table></div>';
	}

	/**
	 * Render one result row.
	 *
	 * @param array $item Result item.
	 * @return void
	 */
	private function render_result_row( $item ) {
		$severity   = isset( $item['severity'] ) ? (string) $item['severity'] : 'warning';
		$rule       = isset( $item['rule'] ) ? (string) $item['rule'] : '';
		$file       = isset( $item['file'] ) ? (string) $item['file'] : '';
		$line       = isset( $item['line'] ) ? (int) $item['line'] : 0;
		$message    = isset( $item['message'] ) ? (string) $item['message'] : '';
		$snippet = ''; // Never display legacy unredacted snippets.
		$suggestion = isset( $item['suggestion'] ) ? (string) $item['suggestion'] : '';

		echo '<tr>';
		echo '<td><span class="nwpcm-badge nwpcm-review-' . esc_attr( $severity ) . '">' . esc_html( NWPCM_I18n::stored_text( $severity ) ) . '</span></td>';
		echo '<td><code>' . esc_html( $rule ) . '</code></td>';
		echo '<td><code>' . esc_html( $file ) . '</code></td>';
		echo '<td>' . esc_html( $line > 0 ? (string) $line : '—' ) . '</td>';
		echo '<td>' . esc_html( NWPCM_I18n::stored_text( $message ) );
		if ( '' !== $snippet ) {
			echo '<br><code class="nwpcm-snippet">' . esc_html( $snippet ) . '</code>';
		}
		echo '</td>';
		echo '<td>' . esc_html( NWPCM_I18n::stored_text( $suggestion ) ) . '</td>';
		echo '</tr>';
	}

	/**
	 * Format timestamp.
	 *
	 * @param int $timestamp Timestamp.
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
