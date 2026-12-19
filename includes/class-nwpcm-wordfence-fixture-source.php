<?php
/** Synthetic Wordfence-shaped JSON normalization only. @package Neutrope\WPCompatibilityMonitor */
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** No URL input, requests, API keys or filesystem access. Not a live API adapter. */
class NWPCM_Wordfence_Fixture_Source implements NWPCM_Advisory_Source {
	private $json;
	private $fetched;
	private $generated;
	private $bindings;
	public function __construct( $json, $fetched_at, $snapshot_generated_at, array $reviewed_product_bindings = array() ) {
		$this->json = $json; $this->fetched = $fetched_at; $this->generated = $snapshot_generated_at;
		$this->bindings = $reviewed_product_bindings;
	}

	private static function timestamp( $value ) {
		if ( ! is_string( $value ) ) { throw new RuntimeException( 'invalid_date' ); }
		foreach ( array( 'Y-m-d\TH:i:s\Z', 'Y-m-d H:i:s' ) as $format ) {
			$date = DateTimeImmutable::createFromFormat( '!' . $format, $value, new DateTimeZone( 'UTC' ) );
			if ( false !== $date && $date->format( $format ) === $value ) { return $date->getTimestamp(); }
		}
		throw new RuntimeException( 'invalid_date' );
	}

	private static function severity( $record ) {
		if ( ! isset( $record['cvss'] ) ) { return 'unknown'; }
		if ( ! is_array( $record['cvss'] ) || ! isset( $record['cvss']['score'] ) ) { throw new RuntimeException( 'invalid_cvss' ); }
		$score = $record['cvss']['score'];
		if ( ( ! is_float( $score ) && ! is_int( $score ) ) || $score < 0 || $score > 10 ) { throw new RuntimeException( 'invalid_cvss' ); }
		return $score >= 9 ? 'critical' : ( $score >= 7 ? 'high' : ( $score >= 4 ? 'medium' : ( $score > 0 ? 'low' : 'unknown' ) ) );
	}

	/** Reject duplicate JSON object keys instead of accepting decoder last-wins. */
	public static function unique_keys( $json ) {
		$stack = array();
		$length = strlen( $json );
		for ( $i = 0; $i < $length; $i++ ) {
			$char = $json[ $i ];
			if ( '{' === $char ) { $stack[] = array(); }
			elseif ( '[' === $char ) { $stack[] = null; }
			elseif ( '}' === $char || ']' === $char ) { array_pop( $stack ); }
			elseif ( '"' === $char ) {
				$start = $i;
				for ( $i++; $i < $length; $i++ ) {
					if ( '\\' === $json[ $i ] ) { $i++; continue; }
					if ( '"' === $json[ $i ] ) { break; }
				}
				$next = $i + 1;
				while ( $next < $length && false !== strpos( " \t\r\n", $json[ $next ] ) ) { $next++; }
				if ( $next < $length && ':' === $json[ $next ] ) {
					$key = json_decode( substr( $json, $start, $i - $start + 1 ), true, 32, JSON_THROW_ON_ERROR );
					$index = count( $stack ) - 1;
					if ( isset( $stack[ $index ][ $key ] ) ) { throw new RuntimeException( 'duplicate_key' ); }
					$stack[ $index ][ $key ] = true;
				}
			}
		}
	}

	public function snapshot() {
		try {
			if ( ! is_string( $this->json ) || strlen( $this->json ) > 1048576 || count( $this->bindings ) > 1000 || ! is_int( $this->fetched ) || ! is_int( $this->generated ) || $this->generated < 0 || $this->generated > $this->fetched ) { throw new RuntimeException( 'invalid_envelope' ); }
			$map = json_decode( $this->json, false, 32, JSON_THROW_ON_ERROR );
			self::unique_keys( $this->json );
			if ( ! $map instanceof stdClass || count( get_object_vars( $map ) ) > NWPCM_Advisory_Matcher::MAX_RECORDS ) { throw new RuntimeException( 'invalid_map' ); }
			$feed = array( 'schema' => 1, 'status' => 'ok', 'provider' => 'wordfence-shaped-synthetic', 'license' => 'Synthetic fixture authored for this repository; GPL-2.0-or-later. Not Wordfence vulnerability data.', 'fetched_at' => $this->fetched, 'updated_at' => $this->generated, 'coverage' => array(), 'advisories' => array() );
			$coverage = array();
			foreach ( get_object_vars( $map ) as $key => $object ) {
				if ( ! $object instanceof stdClass ) { throw new RuntimeException( 'invalid_record' ); }
				$record = json_decode( json_encode( $object, JSON_THROW_ON_ERROR ), true, 32, JSON_THROW_ON_ERROR );
				if ( ! isset( $record['id'], $record['software'], $record['informational'], $record['link'], $record['published'], $record['copyrights'] )
					|| $record['id'] !== $key || false !== $record['informational'] || ! is_array( $record['software'] ) || empty( $record['software'] ) || count( $record['software'] ) > 20
					|| ! is_array( $record['copyrights'] ) || empty( $record['copyrights'] ) || count( $record['copyrights'] ) > 10 ) { throw new RuntimeException( 'invalid_record' ); }
				$attribution = array();
				foreach ( $record['copyrights'] as $copyright ) {
					if ( ! is_array( $copyright ) || ! isset( $copyright['notice'], $copyright['license'], $copyright['license_url'] ) ) { throw new RuntimeException( 'missing_attribution' ); }
					$entry = array();
					foreach ( array( 'notice', 'license', 'license_url' ) as $field ) {
						if ( ! is_string( $copyright[ $field ] ) || '' === $copyright[ $field ] || strlen( $copyright[ $field ] ) > 2000 ) { throw new RuntimeException( 'invalid_attribution' ); }
						$entry[ $field ] = $copyright[ $field ];
					}
					$attribution[] = $entry;
				}
				foreach ( $record['software'] as $software ) {
					if ( ! is_array( $software ) || ! isset( $software['type'], $software['slug'], $software['affected_versions'], $software['patched'], $software['patched_versions'] )
						|| ! in_array( $software['type'], array( 'core', 'plugin', 'theme' ), true ) || ! is_bool( $software['patched'] )
						|| ! is_array( $software['patched_versions'] ) || count( $software['patched_versions'] ) > 20
						|| ! is_array( $software['affected_versions'] ) || empty( $software['affected_versions'] ) || count( $software['affected_versions'] ) > 20 ) { throw new RuntimeException( 'invalid_software' ); }
					$fixed = array_values( $software['patched_versions'] );
					if ( $software['patched'] !== ( count( $fixed ) > 0 ) ) { throw new RuntimeException( 'conflicting_patch_metadata' ); }
					foreach ( $fixed as $version ) { if ( ! NWPCM_Advisory_Version::supported( $version ) ) { throw new RuntimeException( 'unsupported_fixed_version' ); } }
					// A provider slug alone cannot distinguish a private product with the same name.
					if ( ! is_string( $software['slug'] ) ) { throw new RuntimeException( 'invalid_software' ); }
					$binding_key = $record['id'] . ':' . $software['type'] . ':' . $software['slug'];
					$product = isset( $this->bindings[ $binding_key ] ) ? $this->bindings[ $binding_key ] : null;
					if ( ! is_array( $product ) || ! isset( $product['type'], $product['slug'], $product['origin'] ) || $product['type'] !== $software['type'] || $product['slug'] !== $software['slug'] || 'wordpress.org' !== $product['origin'] ) { throw new RuntimeException( 'unreviewed_product_binding' ); }
					$ranges = array();
					foreach ( $software['affected_versions'] as $range ) {
						if ( ! is_array( $range ) || ! isset( $range['from_version'], $range['to_version'], $range['from_inclusive'], $range['to_inclusive'] ) ) { throw new RuntimeException( 'invalid_range' ); }
						$ranges[] = array( 'lower' => '*' === $range['from_version'] ? null : $range['from_version'], 'upper' => '*' === $range['to_version'] ? null : $range['to_version'], 'lower_inclusive' => $range['from_inclusive'], 'upper_inclusive' => $range['to_inclusive'] );
					}
					$feed['advisories'][] = array( 'id' => $record['id'], 'product' => $product, 'ranges' => $ranges, 'fixed_version' => 1 === count( $fixed ) ? $fixed[0] : null, 'fixed_versions' => $fixed, 'severity' => self::severity( $record ), 'source_url' => $record['link'], 'published_at' => self::timestamp( $record['published'] ), 'attribution' => $attribution );
					if ( count( $feed['advisories'] ) > NWPCM_Advisory_Matcher::MAX_RECORDS ) { throw new RuntimeException( 'record_limit' ); }
					$coverage[ json_encode( $product, JSON_THROW_ON_ERROR ) ] = $product;
				}
			}
			$feed['coverage'] = array_values( $coverage );
			if ( ! NWPCM_Advisory_Matcher::is_valid_snapshot( $feed ) ) { throw new RuntimeException( 'invalid_normalized_feed' ); }
			return $feed;
		} catch ( Throwable $e ) {
			return array( 'status' => 'invalid_feed', 'provider' => 'wordfence-shaped-synthetic', 'synthetic' => true );
		}
	}
}
