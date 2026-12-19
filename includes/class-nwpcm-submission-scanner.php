<?php
/**
 * WordPress.org pre-submission source scanner.
 *
 * This scanner is manual-only. It does not run on login, normal admin page load,
 * or WP-Cron. It uses conservative line-based checks for review-risk signals.
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Review Guard source scanner.
 */
class NWPCM_Submission_Scanner {

	/**
	 * Target file extensions.
	 *
	 * @var array
	 */
	private $extensions = array( 'php', 'js', 'css', 'txt', 'md', 'json' );

	/**
	 * Excluded directory names.
	 *
	 * @var array
	 */
	private $excluded_dirs = array( '.git', '.github', '.claude', 'vendor', 'node_modules', 'dist', 'build', 'cache', 'logs' );

	/**
	 * Run source scanner.
	 *
	 * @param string $target_path Absolute target directory path.
	 * @return array
	 */
	private $started;
	private $bytes = 0;
	private $skipped = array();
	private $status = 'complete';
	private $count = 0;
	private $visited = 0;
	private $target;

	public function run_scan( $target_path ) {
		$this->started = microtime( true );
		$this->bytes = 0;
		$this->count = 0;
		$this->visited = 0;
		$this->skipped = array();
		$this->status = 'complete';
		$this->target = NWPCM_Scan_Policy::resolve( '' === trim( $target_path ) ? WP_PLUGIN_DIR : $target_path );
		$results = array();
		$scanned = 0;
		if ( ! NWPCM_Scan_Policy::allowed() || false === $this->target || ! is_dir( $this->target ) || ! is_readable( $this->target ) ) {
			$this->status = 'failed';
			$this->skip( 'unauthorized_or_unreadable_target' );
			return $this->build_result( '', array(), 0 );
		}
		try {
			$iterator = new RecursiveIteratorIterator( new RecursiveCallbackFilterIterator(
				new RecursiveDirectoryIterator( $this->target, FilesystemIterator::SKIP_DOTS ), array( $this, 'filter_path' )
			) );
			foreach ( $iterator as $file ) {
				if ( $this->limited() ) {
					$this->skip( 'budget' );
					break;
				}
				if ( ! $file->isFile() || ! in_array( strtolower( $file->getExtension() ), $this->extensions, true ) ) {
					$this->skip( 'outside_file_types', false );
					continue;
				}
				$path = NWPCM_Scan_Policy::resolve( $file->getPathname() );
				if ( false === $path || ! is_readable( $path ) || $file->getSize() > NWPCM_Scan_Policy::MAX_FILE_BYTES ) {
					$this->skip( 'unreadable_unsafe_or_oversized' );
					continue;
				}
				$scanned++;
				$results = array_merge( $results, $this->scan_file( $path, $this->target ) );
			}
		} catch ( Throwable $e ) {
			$this->skip( 'traversal_failure' );
		}
		usort( $results, array( $this, 'sort_results' ) );
		return $this->build_result( NWPCM_Scan_Policy::label( $this->target ), $results, $scanned );
	}

	private function skip( $reason, $partial = true ) {
		$this->skipped[ $reason ] = isset( $this->skipped[ $reason ] ) ? $this->skipped[ $reason ] + 1 : 1;
		if ( $partial && 'failed' !== $this->status ) {
			$this->status = 'partial';
		}
	}

	private function limited() {
		return microtime( true ) - $this->started >= NWPCM_Scan_Policy::MAX_SECONDS
			|| $this->visited >= NWPCM_Scan_Policy::MAX_FILES
			|| $this->bytes >= NWPCM_Scan_Policy::MAX_BYTES
			|| $this->count >= NWPCM_Scan_Policy::MAX_RESULTS;
	}

	public function filter_path( $current ) {
		if ( $this->limited() ) {
			throw new RuntimeException( 'budget' );
		}
		$this->visited++;
		if ( $current->isLink() || false === NWPCM_Scan_Policy::resolve( $current->getPathname() ) ) {
			$this->skip( 'unsafe_path' );
			return false;
		}
		if ( $current->isDir() && in_array( $current->getFilename(), $this->excluded_dirs, true ) ) {
			$this->skip( 'excluded_directory', false );
			return false;
		}
		return true;
	}

	private function scan_file( $file, $target_path ) {
		$results = array();
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Read-only bounded streaming of an approved local file; WP_Filesystem get_contents loads the whole file.
		$handle = fopen( $file, 'rb' );
		if ( false === $handle ) {
			$this->skip( 'read_failure' );
			return $results;
		}
		$relative = $this->relative_path( $file, $target_path );
		$number = 0;
		$file_bytes = 0;
		try {
			while ( ! feof( $handle ) ) {
				if ( $this->limited() || $file_bytes >= NWPCM_Scan_Policy::MAX_FILE_BYTES ) {
					$this->skip( 'budget' );
					break;
				}
				$line = fgets( $handle, 8193 );
				if ( false === $line ) {
					if ( ! feof( $handle ) ) { $this->skip( 'read_failure' ); }
					break;
				}
				$number++;
				$this->bytes += strlen( $line );
				$file_bytes += strlen( $line );
				if ( 8192 === strlen( $line ) && "\n" !== substr( $line, -1 ) ) {
					$this->skip( 'long_line' );
					break;
				}
				$found = $this->check_trialware( $relative, $number, $line );
				if ( 'php' === strtolower( pathinfo( $file, PATHINFO_EXTENSION ) ) ) {
					$found = array_merge( $found, $this->check_superglobals( $relative, $number, $line ), $this->check_sanitizer_helper( $relative, $number, $line ) );
				}
				$found = array_merge( $found, $this->check_short_prefix( $relative, $number, $line ) );
				$remaining = NWPCM_Scan_Policy::MAX_RESULTS - $this->count;
				if ( count( $found ) > $remaining ) { $this->skip( 'result_limit' ); }
				$found = array_slice( $found, 0, $remaining );
				$this->count += count( $found );
				$results = array_merge( $results, $found );
			}
		} finally {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the bounded read-only stream.
			fclose( $handle );
		}
		return $results;
	}

	/**
	 * Trialware / locked feature checks.
	 *
	 * @param string $file File path.
	 * @param int    $line_number Line number.
	 * @param string $line Line.
	 * @return array
	 */
	private function check_trialware( $file, $line_number, $line ) {
		$trimmed = trim( $line );
		if ( preg_match( '/^\s*\*?\s*License( URI)?:/i', $trimmed ) ) {
			return array();
		}

		$patterns = array(
			'/\bLicense::/i',
			'/\blicense_type\b/i',
			'/\bFREE_[A-Z0-9_]*_LIMIT\b/',
			'/\bwould_exceed_limit\b/i',
			'/\bFree version\b/i',
			'/\bFree plan\b/i',
			'/\bPro plan\b/i',
			'/\bupgrade to Pro\b/i',
			'/\btrialware\b/i',
			'/\blocked\b/i',
			'/\blimit reached\b/i',
			'/\btrial\b/i',
		);

		$is_signal = false;
		foreach ( $patterns as $pattern ) {
			if ( preg_match( $pattern, $line ) ) {
				$is_signal = true;
				break;
			}
		}

		// A bare "N / N" ratio is only a trialware signal next to plan/limit wording.
		// This keeps comments like "Cast a checkbox value to 1 / 0." from being flagged.
		if ( ! $is_signal
			&& preg_match( '/\b\d+\s*\/\s*\d+\b/', $line )
			&& preg_match( '/\b(?:free|limit|trial|pro|locked|upgrade|quota|plan)\b/i', $line ) ) {
			$is_signal = true;
		}

		if ( ! $is_signal ) {
			return array();
		}

		return array(
			NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_WARNING,
				'TRIALWARE_SIGNAL',
				$file,
				$line_number,
				'Potential trialware, locked feature, Pro upsell, or free-limit language found.',
				$line,
				'Review whether functionality is actually locked or time-limited. Upsell wording alone does not establish a policy violation.'
			),
		);
	}

	/**
	 * Raw superglobal checks.
	 *
	 * @param string $file File path.
	 * @param int    $line_number Line number.
	 * @param string $line Line.
	 * @return array
	 */
	private function check_superglobals( $file, $line_number, $line ) {
		$results = array();
		if ( preg_match( '/phpcs:ignore\s+WordPress\.Security\.ValidatedSanitizedInput\.(InputNotSanitized|MissingUnslash)/', $line ) ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_ERROR,
				'SUPERGLOBAL_PHPCS_IGNORE',
				$file,
				$line_number,
				'PHPCS ignore for unslashed or unsanitized input found.',
				$line,
				'Remove the ignore and make wp_unslash() plus a WordPress sanitizer visible inline.'
			);
		}

		// Ignore a trailing phpcs:ignore comment before judging the code itself.
		$code = preg_replace( '!//\s*phpcs:ignore.*$!i', '', $line );

		if ( ! preg_match( '/\$_(POST|GET|REQUEST|FILES)\b/', $code ) ) {
			return $results;
		}

		$stack = array();
		$previous = '';
		$raw = false;
		foreach ( token_get_all( '<?php ' . $code ) as $token ) {
			if ( is_array( $token ) ) {
				if ( in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG ), true ) ) { continue; }
				if ( T_VARIABLE === $token[0] && preg_match( '/^\$_(?:POST|GET|REQUEST|FILES)$/', $token[1] ) ) {
					$safe_context = array_intersect( $stack, array( 'isset', 'empty', 'is_string', 'is_array', 'is_scalar', 'wp_unslash' ) );
					if ( empty( $safe_context ) ) { $raw = true; }
				}
				$previous = in_array( $token[0], array( T_STRING, T_ISSET, T_EMPTY ), true ) ? strtolower( $token[1] ) : '';
			} else {
				if ( '(' === $token ) { $stack[] = $previous; }
				if ( ')' === $token ) { array_pop( $stack ); }
				$previous = '';
			}
		}
		if ( $raw ) {
			$results[] = NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_ERROR,
				'RAW_SUPERGLOBAL_MISSING_UNSLASH', $file, $line_number,
				'Raw request input without visible wp_unslash(); manual security review required.', $line,
				'Validate type and authorization, then unslash and sanitize each input. This heuristic does not prove exploitability.'
			);
		}

		return $results;
	}

	/**
	 * Whether every superglobal on the line is only an isset()/empty() existence guard.
	 *
	 * Such a line checks for presence without reading, comparing, assigning, sanitizing,
	 * or passing the value, so it does not need wp_unslash().
	 *
	 * @param string $code Line with any trailing phpcs:ignore comment removed.
	 * @return bool
	 */
	private function is_superglobal_existence_only( $code ) {
		$stripped = preg_replace(
			'/\b(?:isset|empty)\s*\(\s*\$_(?:POST|GET|REQUEST|FILES)\s*\[[^\]]*\]\s*(?:,\s*\$_(?:POST|GET|REQUEST|FILES)\s*\[[^\]]*\]\s*)*\)/',
			'',
			$code
		);

		return ! preg_match( '/\$_(POST|GET|REQUEST|FILES)\b/', $stripped );
	}

	/**
	 * Custom Sanitizer helper checks.
	 *
	 * @param string $file File path.
	 * @param int    $line_number Line number.
	 * @param string $line Line.
	 * @return array
	 */
	private function check_sanitizer_helper( $file, $line_number, $line ) {
		if ( ! preg_match( '/\bSanitizer::(text|textarea|enum|report_month)\s*\(/', $line ) ) {
			return array();
		}

		$has_superglobal = preg_match( '/\$_(POST|GET|REQUEST|FILES)\b/', $line );
		return array(
			NWPCM_Rule_Result::make(
				$has_superglobal ? NWPCM_Rule_Result::SEVERITY_ERROR : NWPCM_Rule_Result::SEVERITY_WARNING,
				$has_superglobal ? 'SANITIZER_HELPER_WITH_SUPERGLOBAL' : 'SANITIZER_HELPER_USAGE',
				$file,
				$line_number,
				$has_superglobal ? 'Custom Sanitizer helper receives a raw request superglobal.' : 'Custom Sanitizer helper usage found.',
				$line,
				'Make wp_unslash() plus a WordPress standard sanitizer visible inline before any helper indirection.'
			),
		);
	}

	/**
	 * Short public prefix checks.
	 *
	 * @param string $file File path.
	 * @param int    $line_number Line number.
	 * @param string $line Line.
	 * @return array
	 */
	private function check_short_prefix( $file, $line_number, $line ) {
		// Only lines mentioning an srd_ / srd- / SRD_ token are relevant.
		if ( ! preg_match( '/srd[_-]/i', $line ) ) {
			return array();
		}

		// Documentation never blocks: surface as a low-priority reminder only.
		if ( preg_match( '#(^|/)docs/|readme\.txt$#i', $file ) ) {
			return array(
				NWPCM_Rule_Result::make(
					NWPCM_Rule_Result::SEVERITY_WARNING,
					'DOCS_OLD_PREFIX',
					$file,
					$line_number,
					'Old short prefix found in docs.',
					$line,
					$this->short_prefix_recommendation()
				),
			);
		}

		// CSS / JS asset files only hold client-side selectors, class names, and
		// string literals. These are never public WordPress (PHP) identifiers.
		if ( preg_match( '/\.(css|js)$/i', $file ) ) {
			return array();
		}

		// High-confidence public WordPress identifiers => ERROR.
		if ( $this->is_short_prefix_error_context( $line ) ) {
			return array(
				NWPCM_Rule_Result::make(
					NWPCM_Rule_Result::SEVERITY_ERROR,
					'SHORT_EXTERNAL_PREFIX',
					$file,
					$line_number,
					'Short generic prefix appears in a public WordPress identifier.',
					$line,
					$this->short_prefix_recommendation()
				),
			);
		}

		// HTML id/for/class attributes, CSS class selectors, and JS class strings
		// are presentational markup, not public WordPress identifiers. Do not flag.
		if ( $this->is_presentational_srd( $line ) ) {
			return array();
		}

		// String identifiers remain reviewable; local variable names alone are not public identifiers.
		// surface as a warning so a genuine public identifier is never missed.
		if ( preg_match( '/[\'\"]srd[_-][a-z0-9_-]+[\'\"]/', $line ) ) {
			return array(
				NWPCM_Rule_Result::make(
					NWPCM_Rule_Result::SEVERITY_WARNING,
					'SHORT_PREFIX_REVIEW',
					$file,
					$line_number,
					'Short prefix found in a lower-risk context. Confirm it is not a public WordPress identifier.',
					$line,
					$this->short_prefix_recommendation()
				),
			);
		}

		return array();
	}

	/**
	 * Whether the line uses the short srd prefix in a public WordPress identifier.
	 *
	 * @param string $line Line.
	 * @return bool
	 */
	private function is_short_prefix_error_context( $line ) {
		// Direct public identifiers.
		if ( preg_match( '/\bfunction\s+srd_[a-z0-9_]+\s*\(/i', $line )
			|| preg_match( '/\badmin_post_srd_/', $line )
			|| preg_match( '/\bsrd_google_oauth_callback\b/', $line )
			|| preg_match( '/\bSRD_[A-Z0-9_]+\b/', $line )
			|| preg_match( '/\$wpdb->prefix\s*\.\s*[\'\"]srd_/', $line )
			|| preg_match( '/\bnew\s+WP_Error\s*\(\s*[\'\"]srd_/', $line ) ) {
			return true;
		}

		// Option / transient / cron / nonce keys passed to WordPress functions.
		// The 'srd_' literal can be any argument, so match the call and the literal.
		if ( preg_match( '/\b(?:get_option|update_option|delete_option|add_option|get_transient|set_transient|delete_transient|wp_schedule_event|wp_next_scheduled|wp_clear_scheduled_hook|wp_nonce_field|check_admin_referer|wp_create_nonce|wp_verify_nonce)\s*\(/', $line )
			&& preg_match( '/[\'\"]srd_[a-z0-9_]+[\'\"]/', $line ) ) {
			return true;
		}

		// Enqueue handles use the kebab 'srd-' form and are public identifiers.
		if ( preg_match( '/\b(?:wp_enqueue_script|wp_enqueue_style)\s*\(/', $line )
			&& preg_match( '/[\'\"]srd-[a-z0-9-]+[\'\"]/', $line ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Whether the srd token only appears as presentational HTML/CSS/JS markup.
	 *
	 * @param string $line Line.
	 * @return bool
	 */
	private function is_presentational_srd( $line ) {
		// HTML id / for / class attribute values, e.g. id="srd-x" for="srd-x" class="srd-x".
		if ( preg_match( '/[\'\"]class[\'\"]\s*=>\s*[\'\"]srd-[a-z0-9_-]+[\'\"]/i', $line ) ) {
			return true;
		}
		if ( preg_match( '/\b(?:id|for|class)\s*=\s*[\'\"][^\'\"]*srd-/i', $line ) ) {
			return true;
		}
		// CSS class selector ".srd-...".
		if ( preg_match( '/\.srd-[a-z0-9_-]+/i', $line ) ) {
			return true;
		}
		// JS class manipulation referencing an srd- token.
		if ( preg_match( '/\b(?:addClass|removeClass|toggleClass|hasClass|classList|className)\b[^;]*srd-/', $line ) ) {
			return true;
		}
		return false;
	}

	/**
	 * Recommended prefix guidance shared by the short-prefix checks.
	 *
	 * @return string
	 */
	private function short_prefix_recommendation() {
		return 'Use Neutrope standard prefixes such as NEUTROPE_{PLUGIN}_..., neutrope_{plugin}_..., or neutrope-{plugin}-... for public identifiers.';
	}

	/**
	 * Docs identifier drift checks.
	 *
	 * @param string $file File path.
	 * @param int    $line_number Line number.
	 * @param string $line Line.
	 * @return array
	 */
	private function check_docs_identifier_drift( $file, $line_number, $line ) {
		if ( ! preg_match( '#(^|/)docs/|readme\.txt$#i', $file ) ) {
			return array();
		}
		if ( ! preg_match( '/(admin_post_srd_|srd_google_oauth_callback|\bSRD_[A-Z0-9_]+\b|\bsrd_[a-z0-9_]+\b|\bsrd-[a-z0-9-]+\b)/', $line ) ) {
			return array();
		}

		return array(
			NWPCM_Rule_Result::make(
				NWPCM_Rule_Result::SEVERITY_WARNING,
				'DOCS_IDENTIFIER_DRIFT',
				$file,
				$line_number,
				'Documentation may contain an old identifier after a prefix change.',
				$line,
				'Update docs to match the current public identifiers used in code.'
			),
		);
	}

	/**
	 * Build final result payload.
	 *
	 * @param string $target_path Target path.
	 * @param array  $results Results.
	 * @param int    $files_scanned Number of files scanned.
	 * @return array
	 */
	private function build_result( $target_path, $results, $files_scanned ) {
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
			'scan_id' => wp_generate_uuid4(),
			'scanner_version' => NWPCM_VERSION,
			'rule_version' => NWPCM_Scan_Policy::RULE_VERSION,
			'bytes_read' => $this->bytes,
			'visited' => $this->visited,
			'skipped' => $this->skipped,
			'coverage' => 'Heuristic line checks; excluded directories and unsupported file types are outside coverage. No vulnerability-free guarantee.',
			'generated_at'  => time(),
			'target_path'   => $target_path,
			'files_scanned' => $files_scanned,
			'summary'       => $summary,
			'results'       => array_values( $results ),
		);
	}

	/**
	 * Make a relative path.
	 *
	 * @param string $file File path.
	 * @param string $base Base path.
	 * @return string
	 */
	private function relative_path( $file, $base ) {
		$file = str_replace( '\\', '/', $file );
		$base = rtrim( str_replace( '\\', '/', $base ), '/' ) . '/';
		if ( 0 === strpos( $file, $base ) ) {
			return substr( $file, strlen( $base ) );
		}
		return $file;
	}

	/**
	 * Sort results by severity, file, and line.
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
		$file_compare = strcmp( (string) $a['file'], (string) $b['file'] );
		if ( 0 !== $file_compare ) {
			return $file_compare;
		}
		return (int) $a['line'] - (int) $b['line'];
	}
}
