<?php
/**
 * Offline advisory prototype. Not registered in the production plugin bootstrap.
 *
 * @package Neutrope\WPCompatibilityMonitor
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Provider boundary: return a normalized snapshot, never receive site inventory. */
interface NWPCM_Advisory_Source {
	/** @return array Normalized snapshot, including freshness and coverage. */
	public function snapshot();
}

/** In-memory synthetic source. No filesystem, HTTP, credentials or persistent cache. */
class NWPCM_Local_Advisory_Source implements NWPCM_Advisory_Source {
	private $data;
	public function __construct( array $data ) { $this->data = $data; }
	public function snapshot() { return $this->data; }
}

/** Conservative numeric-release range comparison; unsupported forms remain unknown. */
class NWPCM_Advisory_Version {
	public static function supported( $version ) {
		return is_string( $version ) && strlen( $version ) <= 40
			&& 1 === preg_match( '/^(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,3}$/D', $version );
	}

	private static function normalized( $version ) {
		return implode( '.', array_pad( explode( '.', $version ), 4, '0' ) );
	}

	public static function valid_range( $range ) {
		if ( ! is_array( $range ) || ! array_key_exists( 'lower', $range ) || ! array_key_exists( 'upper', $range )
			|| ! isset( $range['lower_inclusive'], $range['upper_inclusive'] )
			|| ! is_bool( $range['lower_inclusive'] ) || ! is_bool( $range['upper_inclusive'] ) ) { return false; }
		foreach ( array( 'lower', 'upper' ) as $key ) {
			if ( null !== $range[ $key ] && ! self::supported( $range[ $key ] ) ) { return false; }
		}
		if ( null !== $range['lower'] && null !== $range['upper'] ) {
			$order = version_compare( self::normalized( $range['lower'] ), self::normalized( $range['upper'] ) );
			if ( $order > 0 || ( 0 === $order && ( ! $range['lower_inclusive'] || ! $range['upper_inclusive'] ) ) ) { return false; }
		}
		return true;
	}

	/** @return bool|null Null means unsupported, never a negative match. */
	public static function matches( $version, $range ) {
		if ( ! self::supported( $version ) || ! self::valid_range( $range ) ) { return null; }
		foreach ( array( 'lower', 'upper' ) as $key ) {
			if ( null === $range[ $key ] ) { continue; }
			$order = version_compare( self::normalized( $version ), self::normalized( $range[ $key ] ) );
			if ( ( 'lower' === $key && $order < 0 ) || ( 'upper' === $key && $order > 0 )
				|| ( 0 === $order && ! $range[ $key . '_inclusive' ] ) ) { return false; }
		}
		return true;
	}
}

/** Pure matching engine. No options, hooks, notifications or network calls. */
class NWPCM_Advisory_Matcher {
	private static function url_scheme( $url ) {
		if ( function_exists( 'wp_parse_url' ) ) { return wp_parse_url( $url, PHP_URL_SCHEME ); }
		// phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Standalone offline CLI has no WordPress functions; WordPress uses wp_parse_url above.
		return parse_url( $url, PHP_URL_SCHEME );
	}
	const MAX_RECORDS = 1000;
	const MAX_AGE = 86400;

	/** Shared validation for offline normalizers; malformed data is never dropped. */
	public static function is_valid_snapshot( $feed ) { return self::valid_feed( $feed ); }

	private static function identity( $product ) {
		if ( ! is_array( $product ) || ! isset( $product['type'], $product['slug'], $product['origin'] )
			|| ! in_array( $product['type'], array( 'core', 'plugin', 'theme' ), true )
			|| ! is_string( $product['slug'] ) || ! preg_match( '/^[a-z0-9][a-z0-9-]{0,99}$/D', $product['slug'] )
			|| 'wordpress.org' !== $product['origin']
			|| ( 'core' === $product['type'] && 'wordpress' !== $product['slug'] ) ) { return null; }
		return $product['origin'] . ':' . $product['type'] . ':' . $product['slug'];
	}

	private static function valid_feed( $feed ) {
		if ( ! is_array( $feed ) || ! isset( $feed['schema'], $feed['status'], $feed['fetched_at'], $feed['updated_at'], $feed['provider'], $feed['license'], $feed['coverage'], $feed['advisories'] )
			|| 1 !== $feed['schema'] || 'ok' !== $feed['status']
			|| ! is_int( $feed['fetched_at'] ) || ! is_int( $feed['updated_at'] )
			|| $feed['updated_at'] < 0 || $feed['updated_at'] > $feed['fetched_at']
			|| ! is_string( $feed['provider'] ) || '' === $feed['provider'] || strlen( $feed['provider'] ) > 100
			|| ! is_string( $feed['license'] ) || '' === $feed['license'] || strlen( $feed['license'] ) > 2000
			|| ! is_array( $feed['coverage'] ) || count( $feed['coverage'] ) > self::MAX_RECORDS
			|| ! is_array( $feed['advisories'] ) || count( $feed['advisories'] ) > self::MAX_RECORDS ) { return false; }
		foreach ( $feed['coverage'] as $product ) { if ( null === self::identity( $product ) ) { return false; } }
		$seen = array();
		foreach ( $feed['advisories'] as $item ) {
			if ( ! is_array( $item ) || ! isset( $item['id'], $item['product'], $item['ranges'], $item['severity'], $item['source_url'], $item['published_at'] )
				|| ! array_key_exists( 'fixed_version', $item ) || null === self::identity( $item['product'] )
				|| ! is_string( $item['id'] ) || ! preg_match( '/^[A-Za-z0-9-]{1,100}$/D', $item['id'] )
				|| ! in_array( $item['severity'], array( 'unknown', 'low', 'medium', 'high', 'critical' ), true )
				|| ! is_int( $item['published_at'] ) || $item['published_at'] < 0 || $item['published_at'] > $feed['updated_at']
				|| ! is_string( $item['source_url'] ) || strlen( $item['source_url'] ) > 2048
				|| ! filter_var( $item['source_url'], FILTER_VALIDATE_URL ) || 'https' !== self::url_scheme( $item['source_url'] )
				|| ! is_array( $item['ranges'] ) || empty( $item['ranges'] ) || count( $item['ranges'] ) > 20
				|| ( null !== $item['fixed_version'] && ! NWPCM_Advisory_Version::supported( $item['fixed_version'] ) ) ) { return false; }
			$key = self::identity( $item['product'] ) . ':' . $item['id'];
			if ( isset( $seen[ $key ] ) ) { return false; }
			$seen[ $key ] = true;
			if ( isset( $item['fixed_versions'] ) ) {
				if ( ! is_array( $item['fixed_versions'] ) || count( $item['fixed_versions'] ) > 20 ) { return false; }
				foreach ( $item['fixed_versions'] as $version ) { if ( ! NWPCM_Advisory_Version::supported( $version ) ) { return false; } }
			}
			if ( isset( $item['attribution'] ) ) {
				if ( ! is_array( $item['attribution'] ) || count( $item['attribution'] ) > 10 ) { return false; }
				foreach ( $item['attribution'] as $entry ) {
					foreach ( array( 'notice', 'license', 'license_url' ) as $field ) {
						if ( ! isset( $entry[ $field ] ) || ! is_string( $entry[ $field ] ) || strlen( $entry[ $field ] ) > 2000 ) { return false; }
					}
					if ( ! filter_var( $entry['license_url'], FILTER_VALIDATE_URL ) || 'https' !== self::url_scheme( $entry['license_url'] ) ) { return false; }
				}
			}
			foreach ( $item['ranges'] as $range ) { if ( ! NWPCM_Advisory_Version::valid_range( $range ) ) { return false; } }
		}
		return true;
	}

	public function assess( array $component, NWPCM_Advisory_Source $source, $now ) {
		$result = array( 'status' => 'unknown_identity', 'findings' => array(), 'coverage' => 'unknown', 'synthetic' => true );
		$identity = self::identity( $component );
		// A slug/header alone cannot establish origin or distinguish a private fork.
		if ( null === $identity || ! isset( $component['identity_verified'] ) || true !== $component['identity_verified'] ) { return $result; }
		if ( ! isset( $component['version'] ) || ! NWPCM_Advisory_Version::supported( $component['version'] ) ) {
			$result['status'] = 'unsupported_version'; return $result;
		}
		try { $feed = $source->snapshot(); } catch ( Throwable $e ) { $result['status'] = 'failed_feed'; return $result; }
		if ( is_array( $feed ) && isset( $feed['status'] ) && 'invalid_feed' === $feed['status'] ) { $result['status'] = 'invalid_feed'; return $result; }
		if ( ! is_array( $feed ) || ! isset( $feed['status'] ) || 'ok' !== $feed['status'] ) { $result['status'] = 'failed_feed'; return $result; }
		if ( ! self::valid_feed( $feed ) || ! is_int( $now ) || $feed['fetched_at'] > $now ) { $result['status'] = 'invalid_feed'; return $result; }
		$result['provider'] = $feed['provider'];
		$result['license'] = $feed['license'];
		$result['fetched_at'] = $feed['fetched_at'];
		$result['updated_at'] = $feed['updated_at'];
		$covered = false;
		foreach ( $feed['coverage'] as $product ) { if ( self::identity( $product ) === $identity ) { $covered = true; } }
		$result['coverage'] = $covered ? 'listed_product' : 'unknown';
		foreach ( $feed['advisories'] as $item ) {
			if ( self::identity( $item['product'] ) !== $identity ) { continue; }
			foreach ( $item['ranges'] as $range ) {
				if ( true === NWPCM_Advisory_Version::matches( $component['version'], $range ) ) {
					$result['findings'][] = array(
						'id' => $item['id'], 'severity' => $item['severity'], 'source_url' => $item['source_url'],
						'affected_ranges' => $item['ranges'], 'matched_range' => $range,
						'fixed_version' => $item['fixed_version'], 'published_at' => $item['published_at'],
						'fixed_versions' => isset( $item['fixed_versions'] ) ? $item['fixed_versions'] : ( null === $item['fixed_version'] ? array() : array( $item['fixed_version'] ) ),
						'attribution' => isset( $item['attribution'] ) ? $item['attribution'] : array(),
						'product' => $item['product'], 'installed_version' => $component['version'],
						'active' => isset( $component['active'] ) && true === $component['active'],
					);
					break;
				}
			}
		}
		if ( $now - $feed['fetched_at'] >= self::MAX_AGE || $now - $feed['updated_at'] >= self::MAX_AGE ) { $result['status'] = 'stale_feed'; }
		elseif ( ! empty( $result['findings'] ) ) { $result['status'] = 'affected'; }
		else { $result['status'] = $covered ? 'no_known_match' : 'unknown_coverage'; }
		return $result;
	}
}
