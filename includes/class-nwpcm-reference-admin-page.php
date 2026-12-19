<?php
/** Manual reference management; no remote services. @package Neutrope\WPCompatibilityMonitor */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class NWPCM_Reference_Admin_Page {
	const MENU_SLUG = 'nwpcm-reference-data';
	const ACTION = 'nwpcm_import_references';
	const NONCE = 'nwpcm_import_references_v1';
	private $factory;

	/** Factory injection is for local tests, never taken from request data. */
	public function __construct( $factory = null ) { $this->factory = $factory; }

	public static function allowed() {
		return current_user_can( 'manage_options' ) && current_user_can( 'update_plugins' )
			&& ( ! is_multisite() || current_user_can( 'manage_network_plugins' ) );
	}

	public function register_menu() {
		if ( is_multisite() || ! self::allowed() ) { return; }
		add_management_page( __( 'Reference data', 'neutrope-site-checkup' ), __( 'Reference data', 'neutrope-site-checkup' ), 'update_plugins', self::MENU_SLUG, array( $this, 'render' ) );
	}

	public function register_network_menu() {
		if ( ! is_multisite() || ! self::allowed() ) { return; }
		add_submenu_page( 'settings.php', __( 'Reference data', 'neutrope-site-checkup' ), __( 'Reference data', 'neutrope-site-checkup' ), 'manage_network_plugins', self::MENU_SLUG, array( $this, 'render' ) );
	}

	/** Resolve the configured upload base, not a request path or web-root constant. */
	private function cache( $create = false ) {
		if ( null !== $this->factory ) { return call_user_func( $this->factory ); }
		if ( defined( 'NWPCM_REFERENCE_CACHE_DIR' ) || ! defined( 'NWPCM_REFERENCE_PUBLIC_KEYS' )
			|| ! is_array( NWPCM_REFERENCE_PUBLIC_KEYS ) || empty( NWPCM_REFERENCE_PUBLIC_KEYS )
			|| count( NWPCM_REFERENCE_PUBLIC_KEYS ) > 10 || ! function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) ) { return null; }
		foreach ( NWPCM_REFERENCE_PUBLIC_KEYS as $id => $encoded ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[A-Za-z0-9-]{1,80}$/D', $id ) || ! is_string( $encoded ) ) { return null; }
			$key = base64_decode( $encoded, true );
			if ( false === $key || 32 !== strlen( $key ) ) { return null; }
		}
		$uploads = wp_upload_dir( null, false );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) || ! is_string( $uploads['basedir'] ) || wp_is_stream( $uploads['basedir'] ) ) { return null; }
		$base = untrailingslashit( $uploads['basedir'] );
		if ( '' === $base || ! path_is_absolute( $base ) ) { return null; }
		if ( $create && ! is_dir( $base ) && ! wp_mkdir_p( $base ) ) { return null; }
		$resolved_base = realpath( $base );
		if ( false !== $resolved_base ) {
			if ( ! is_dir( $resolved_base ) ) { return null; }
			$base = $resolved_base;
		} elseif ( $create || is_link( $base ) || file_exists( $base ) ) {
			return null;
		}
		$scope = ( is_multisite() ? get_current_network_id() : 0 ) . ':' . get_current_blog_id();
		$path = $base . '/neutrope-site-checkup-private-' . str_replace( ':', '-', $scope );
		if ( is_link( $path ) ) { return null; }
		if ( $create && ! is_dir( $path ) && ! wp_mkdir_p( $path ) ) { return null; }
		$real = is_dir( $path ) && ! is_link( $path ) ? realpath( $path ) : false;
		if ( false !== $real && wp_normalize_path( $real ) !== wp_normalize_path( $path ) ) { return null; }
		if ( $create && false === $real ) { return null; }
		$secret = hash_hmac( 'sha256', 'neutrope-site-checkup/reference-storage/v1/' . $scope, wp_salt( 'auth' ), true );
		foreach ( array( 'advisory-matcher', 'wordfence-fixture-source', 'product-identity', 'reference-cache' ) as $name ) {
			require_once __DIR__ . '/class-nwpcm-' . $name . '.php';
		}
		return new NWPCM_Reference_Cache( $path, NWPCM_REFERENCE_PUBLIC_KEYS, NWPCM_Reference_Cache::MAX_TTL, $secret, $scope );
	}

	/** All authorization checks happen before constructing or mutating the cache. */
	public function process_import() {
		if ( ! self::allowed() ) { wp_die( esc_html__( 'Access denied', 'neutrope-site-checkup' ), '', array( 'response' => 403 ) ); }
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || ! is_string( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) { wp_die( esc_html__( 'POST required', 'neutrope-site-checkup' ), '', array( 'response' => 405 ) ); }
		check_admin_referer( self::NONCE );
		$cache = $this->cache( true );
		if ( null === $cache ) { return array( 'status' => 'not_configured' ); }
		// Signed JSON is opaque: unslash transport escaping, then verify exact bytes.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact signed bytes are validated cryptographically and against a strict JSON schema.
		$json = isset( $_POST['signed_bundle'] ) && is_string( $_POST['signed_bundle'] ) ? wp_unslash( $_POST['signed_bundle'] ) : null;
		return $cache->import_json( $json, time() );
	}

	public function handle_import() {
		$result = $this->process_import();
		// User-specific, short-lived feedback; no signed payload, keys or paths stored.
		set_transient( 'nwpcm_reference_notice_' . get_current_user_id(), array( 'status' => $result['status'] ), 60 );
		$url = is_multisite() ? network_admin_url( 'settings.php' ) : admin_url( 'tools.php' );
		wp_safe_redirect( add_query_arg( 'page', self::MENU_SLUG, $url ) ); exit;
	}

	public function render() {
		if ( ! self::allowed() ) { wp_die( esc_html__( 'Access denied', 'neutrope-site-checkup' ), '', array( 'response' => 403 ) ); }
		$cache = $this->cache();
		$result = null === $cache ? array( 'status' => 'not_configured' ) : $cache->load( time() );
		echo '<div class="wrap"><h1>' . esc_html__( 'Reference data', 'neutrope-site-checkup' ) . '</h1>';
		echo '<p>' . esc_html__( 'Local reference management only. This is not a vulnerability scan or a safety verdict.', 'neutrope-site-checkup' ) . '</p>';
		$notice = get_transient( 'nwpcm_reference_notice_' . get_current_user_id() );
		if ( is_array( $notice ) && isset( $notice['status'] ) ) {
			echo '<p><strong>' . esc_html__( 'Last import attempt', 'neutrope-site-checkup' ) . ':</strong> ' . esc_html( self::status_label( $notice['status'] ) ) . '</p>';
		}
		$this->render_status( $result );
		if ( null === $cache ) {
			echo '<p>' . esc_html__( 'Configure independently trusted public keys and a writable WordPress uploads directory. Legacy preview cache configuration must be retired explicitly; existing files are not changed.', 'neutrope-site-checkup' ) . '</p>';
		} else {
			echo '<h2>' . esc_html__( 'Import signed JSON', 'neutrope-site-checkup' ) . '</h2><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '">'; wp_nonce_field( self::NONCE );
			echo '<label for="nwpcm-signed-bundle">' . esc_html__( 'Signed bundle (maximum 1 MiB)', 'neutrope-site-checkup' ) . '</label>';
			echo '<textarea id="nwpcm-signed-bundle" name="signed_bundle" class="large-text code" rows="12" maxlength="1048576" required autocomplete="off" spellcheck="false" aria-describedby="nwpcm-import-help"></textarea>';
			echo '<p id="nwpcm-import-help">' . esc_html__( 'A failed import disables use of previous references until a valid reimport succeeds. No external connection is made.', 'neutrope-site-checkup' ) . '</p>';
			echo '<button type="submit" class="button button-primary">' . esc_html__( 'Verify and import', 'neutrope-site-checkup' ) . '</button></form>';
		}
		echo '</div>';
	}

	public static function status_label( $status ) {
		$labels = array(
			'not_configured' => __( 'Not configured', 'neutrope-site-checkup' ),
			'missing' => __( 'Not acquired', 'neutrope-site-checkup' ),
			'fresh' => __( 'Verified, within expiry', 'neutrope-site-checkup' ),
			'expired' => __( 'Expired — unavailable', 'neutrope-site-checkup' ),
			'import_failed' => __( 'Import failed or interrupted — unavailable', 'neutrope-site-checkup' ),
			'verification_failed' => __( 'Verification failed — unavailable', 'neutrope-site-checkup' ),
			'cache_unavailable' => __( 'Cache unavailable', 'neutrope-site-checkup' ),
			'imported' => __( 'Import completed; check current state below', 'neutrope-site-checkup' ),
		);
		return is_string( $status ) && isset( $labels[ $status ] ) ? $labels[ $status ] : __( 'Unknown — unavailable', 'neutrope-site-checkup' );
	}

	private function render_status( array $result ) {
		echo '<h2>' . esc_html__( 'Current cache state', 'neutrope-site-checkup' ) . '</h2><div class="notice notice-info inline"><p><strong>' . esc_html( self::status_label( isset( $result['status'] ) ? $result['status'] : '' ) ) . '</strong></p></div>';
		$kind = isset( $result['data_kind'] ) && is_string( $result['data_kind'] ) ? $result['data_kind'] : 'unknown';
		$labels = array( 'synthetic' => __( 'SYNTHETIC DATA — not for real-site diagnosis', 'neutrope-site-checkup' ), 'reference' => __( 'Declared reference data — not a safety verdict', 'neutrope-site-checkup' ), 'unknown' => __( 'Data kind unverified', 'neutrope-site-checkup' ) );
		echo '<p><strong>' . esc_html( isset( $labels[ $kind ] ) ? $labels[ $kind ] : $labels['unknown'] ) . '</strong></p>';
		echo '<table class="widefat striped"><tbody>';
		foreach ( array( 'sequence' => __( 'Sequence', 'neutrope-site-checkup' ), 'reference_count' => __( 'References', 'neutrope-site-checkup' ), 'binding_count' => __( 'Product bindings', 'neutrope-site-checkup' ), 'imported_at' => __( 'Imported (UTC)', 'neutrope-site-checkup' ), 'issued_at' => __( 'Issued (UTC)', 'neutrope-site-checkup' ), 'expires_at' => __( 'Expires (UTC)', 'neutrope-site-checkup' ) ) as $field => $label ) {
			$value = isset( $result[ $field ] ) && is_int( $result[ $field ] ) ? ( substr( $field, -3 ) === '_at' ? gmdate( 'Y-m-d H:i:s', $result[ $field ] ) : (string) $result[ $field ] ) : '—';
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>' . esc_html( $value ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}
}
