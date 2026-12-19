<?php
/**
 * WordPress.org submission ZIP structure scanner.
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Review Guard ZIP scanner.
 */
class NWPCM_Zip_Scanner {
	private $status = 'not_scanned';

	/**
	 * Scan a ZIP file.
	 *
	 * @param string $zip_path    Absolute ZIP path.
	 * @param string $plugin_slug Expected plugin slug.
	 * @return array
	 */
	public function run_scan( $zip_path, $plugin_slug = '' ) {
		$this->status = 'not_scanned';
		$zip_path = trim( (string) $zip_path );
		$results  = array();

		if ( '' === $zip_path ) {
			return $this->build_result( $zip_path, $results, 0 );
		}

		$this->status = 'failed';
		$real = NWPCM_Scan_Policy::resolve( $zip_path );
		if ( ! NWPCM_Scan_Policy::allowed() || false === $real || ! is_file( $real ) || ! is_readable( $real ) || 'zip' !== strtolower( pathinfo( $real, PATHINFO_EXTENSION ) ) || filesize( $real ) > NWPCM_Scan_Policy::MAX_BYTES ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_ERROR,
				'ZIP_NOT_READABLE',
				basename( $zip_path ),
				0,
				'ZIP file is not readable.',
				'',
				'Provide a readable WordPress.org submission ZIP path.'
			);
			return $this->build_result( $zip_path, $results, 0 );
		}

		if ( ! class_exists( 'ZipArchive' ) ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_WARNING,
				'ZIPARCHIVE_UNAVAILABLE',
				basename( $real ),
				0,
				'ZipArchive is not available in this PHP environment.',
				'',
				'Run ZIP structure checks in an environment with the PHP Zip extension enabled.'
			);
			return $this->build_result( $real, $results, 0 );
		}

		$zip = new ZipArchive();
		if ( true !== $zip->open( $real ) ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_ERROR,
				'ZIP_OPEN_FAILED',
				basename( $real ),
				0,
				'ZIP file could not be opened.',
				'',
				'Rebuild the ZIP with git archive or another reliable ZIP tool.'
			);
			return $this->build_result( $real, $results, 0 );
		}

		$this->status = 'complete';
		$started = microtime( true );
		$entries = array();
		if ( $zip->numFiles > NWPCM_Scan_Policy::MAX_ENTRIES ) {
			$this->status = 'partial';
		}
		for ( $i = 0; $i < min( $zip->numFiles, NWPCM_Scan_Policy::MAX_ENTRIES ); $i++ ) {
			if ( microtime( true ) - $started >= NWPCM_Scan_Policy::MAX_SECONDS ) { $this->status = 'partial'; break; }
			$name = $zip->getNameIndex( $i );
			if ( false === $name || strlen( $name ) > 1024 ) { $this->status = 'partial'; continue; }
			if ( false !== $name && '' !== $name ) {
				$entries[] = str_replace( '\\', '/', $name );
			}
		}
		$zip->close();

		$results = array_merge( $results, $this->check_root( $entries, $plugin_slug, $real ) );
		foreach ( $entries as $entry ) {
			if ( count( $results ) >= NWPCM_Scan_Policy::MAX_RESULTS ) { $this->status = 'partial'; break; }
			$results = array_merge( $results, $this->check_entry( $entry, $real ) );
		}

		usort( $results, array( $this, 'sort_results' ) );

		return $this->build_result( $real, $results, count( $entries ) );
	}

	/**
	 * Check root folder rules.
	 *
	 * @param array  $entries Entries.
	 * @param string $plugin_slug Expected slug.
	 * @param string $zip_path ZIP path.
	 * @return array
	 */
	private function check_root( $entries, $plugin_slug, $zip_path ) {
		$roots = array();
		foreach ( $entries as $entry ) {
			$parts = explode( '/', ltrim( $entry, '/' ) );
			if ( isset( $parts[0] ) && '' !== $parts[0] ) {
				$roots[ $parts[0] ] = true;
			}
		}

		$root_names = array_keys( $roots );
		$results    = array();
		if ( 1 !== count( $root_names ) || ( 1 === count( $entries ) && false === strpos( $entries[0], '/' ) ) ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_ERROR,
				'ZIP_ROOT_NOT_SINGLE_FOLDER',
				basename( $zip_path ),
				0,
				'ZIP root must contain exactly one plugin folder.',
				implode( ', ', $root_names ),
				'Rebuild with git archive --prefix={plugin-slug}/.'
			);
			return $results;
		}

		$root = reset( $root_names );
		if ( '' !== $plugin_slug && $root !== $plugin_slug ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_ERROR,
				'ZIP_ROOT_SLUG_MISMATCH',
				basename( $zip_path ),
				0,
				'ZIP root folder does not match the expected plugin slug.',
				$root,
				'Rebuild the ZIP with --prefix=' . $plugin_slug . '/.'
			);
		}

		return $results;
	}

	/**
	 * Check one entry.
	 *
	 * @param string $entry ZIP entry.
	 * @param string $zip_path ZIP path.
	 * @return array
	 */
	private function check_entry( $entry, $zip_path ) {
		if ( preg_match( '#(^/|^[A-Za-z]:|(^|/)\.\.(/|$))#', $entry ) || false !== strpos( $entry, "\0" ) ) {
			return array( NWPCM_Rule_Result::make( 'error', 'ZIP_UNSAFE_ENTRY', basename( $zip_path ), 0, 'Unsafe archive entry path.', '', 'Rebuild the archive without absolute paths or traversal.' ) );
		}
		$entry_no_root = preg_replace( '#^[^/]+/#', '', $entry );
		$basename      = basename( rtrim( $entry_no_root, '/' ) );

		$blocked_patterns = array(
			'#(^|/)\.git(/|$)#'          => 'ZIP_CONTAINS_GIT_DIR',
			'#(^|/)\.github(/|$)#'       => 'ZIP_CONTAINS_GITHUB_DIR',
			'#(^|/)\.claude(/|$)#'       => 'ZIP_CONTAINS_CLAUDE_DIR',
			'#(^|/)dist(/|$)#'           => 'ZIP_CONTAINS_DIST_DIR',
			'#(^|/)wporg-assets(/|$)#'   => 'ZIP_CONTAINS_WPORG_ASSETS',
			'#(^|/)\.gitignore$#'        => 'ZIP_CONTAINS_GITIGNORE',
			'#(^|/)\.gitattributes$#'    => 'ZIP_CONTAINS_GITATTRIBUTES',
			'#\.(log|cache|tmp)$#i'      => 'ZIP_CONTAINS_DEV_FILE',
			'#(^|/)(phpunit|composer\.lock|package-lock\.json)$#i' => 'ZIP_CONTAINS_DEV_FILE',
		);

		foreach ( $blocked_patterns as $pattern => $rule ) {
			if ( preg_match( $pattern, $entry_no_root ) ) {
				return array(
					NWPCM_Rule_Result::make(
						NWPCM_Rule_Result::SEVERITY_ERROR,
						$rule,
						basename( $zip_path ),
						0,
						'Forbidden file or directory found in submission ZIP.',
						$entry,
						'Exclude hidden, build, and development files from the WordPress.org submission ZIP.'
					),
				);
			}
		}

		if ( '' !== $basename && '.' === substr( $basename, 0, 1 ) ) {
			return array(
				NWPCM_Rule_Result::make(
					NWPCM_Rule_Result::SEVERITY_ERROR,
					'ZIP_CONTAINS_HIDDEN_FILE',
					basename( $zip_path ),
					0,
					'Hidden file found in submission ZIP.',
					$entry,
					'Use .gitattributes export-ignore and git archive to build the ZIP.'
				),
			);
		}

		return array();
	}

	/**
	 * Build result payload.
	 *
	 * @param string $zip_path ZIP path.
	 * @param array  $results Results.
	 * @param int    $entries Number of entries.
	 * @return array
	 */
	private function build_result( $zip_path, $results, $entries ) {
		$summary = array(
			NWPCM_Rule_Result::SEVERITY_ERROR   => 0,
			NWPCM_Rule_Result::SEVERITY_WARNING => 0,
			NWPCM_Rule_Result::SEVERITY_INFO    => 0,
		);
		foreach ( $results as $result ) {
			$severity = isset( $result['severity'] ) ? $result['severity'] : NWPCM_Rule_Result::SEVERITY_WARNING;
			if ( isset( $summary[ $severity ] ) ) {
				$summary[ $severity ]++;
			}
		}

		return array(
			'status' => $this->status,
			'zip_path' => NWPCM_Scan_Policy::label( $zip_path ),
			'entries'  => $entries,
			'summary'  => $summary,
			'results'  => array_values( $results ),
		);
	}

	/**
	 * Sort results.
	 *
	 * @param array $a First result.
	 * @param array $b Second result.
	 * @return int
	 */
	private function sort_results( $a, $b ) {
		$rank = array(
			NWPCM_Rule_Result::SEVERITY_ERROR   => 0,
			NWPCM_Rule_Result::SEVERITY_WARNING => 1,
			NWPCM_Rule_Result::SEVERITY_INFO    => 2,
		);
		$ra   = isset( $a['severity'], $rank[ $a['severity'] ] ) ? $rank[ $a['severity'] ] : 9;
		$rb   = isset( $b['severity'], $rank[ $b['severity'] ] ) ? $rank[ $b['severity'] ] : 9;
		if ( $ra !== $rb ) {
			return $ra - $rb;
		}
		return strcmp( (string) $a['snippet'], (string) $b['snippet'] );
	}
}
