<?php
/**
 * 互換性診断の実行を担当するスキャナ。
 *
 * - 通常の管理画面表示では呼ばれない（重い処理）。
 * - 手動再診断（admin-post）と WP-Cron 実行時のみ run_scan() を呼ぶ。
 * - 更新情報の強制取得（wp_update_plugins 等）は force_remote=true のときのみ。
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * 互換性スキャナ。
 */
class NWPCM_Scanner {

	const STATUS_OK          = 'ok';
	const STATUS_CAUTION     = 'caution';
	const STATUS_NEEDS_CHECK = 'needs_check';
	const STATUS_DANGER      = 'danger';

	/**
	 * 診断を実行し、結果配列を返す。
	 *
	 * @param bool $force_remote true の場合のみ WordPress.org への更新情報取得を強制する。
	 * @return array 診断結果配列。
	 */
	public function run_scan( $force_remote = false ) {
		$force_remote = (bool) $force_remote;

		$wp_version  = $this->get_wp_version();
		$php_version = $this->get_php_version();

		// 手動 / Cron 実行時のみ、更新情報を強制的に取り直す。
		if ( $force_remote ) {
			$this->refresh_update_data();
		}

		$plugins = $this->scan_plugins( $wp_version, $php_version );
		$themes  = $this->scan_themes( $wp_version, $php_version );

		$summary = array(
			self::STATUS_OK          => 0,
			self::STATUS_CAUTION     => 0,
			self::STATUS_NEEDS_CHECK => 0,
			self::STATUS_DANGER      => 0,
		);
		foreach ( $plugins as $plugin ) {
			if ( isset( $plugin['status'], $summary[ $plugin['status'] ] ) ) {
				$summary[ $plugin['status'] ]++;
			}
		}

		return array(
			'generated_at'  => time(),
			'forced_remote' => $force_remote,
			'wp_version'    => $wp_version,
			'php_version'   => $php_version,
			'summary'       => $summary,
			'plugins'       => $plugins,
			'themes'        => $themes,
		);
	}

	/**
	 * 現在の WordPress 本体バージョンを取得する。
	 *
	 * @return string
	 */
	private function get_wp_version() {
		global $wp_version;
		return isset( $wp_version ) ? (string) $wp_version : '';
	}

	/**
	 * 現在の PHP バージョンを取得する。
	 *
	 * @return string
	 */
	private function get_php_version() {
		return defined( 'PHP_VERSION' ) ? PHP_VERSION : (string) phpversion();
	}

	/**
	 * 更新情報を強制的に取り直す。
	 *
	 * 外部通信に失敗しても例外を握りつぶし、診断・管理画面を止めない。
	 *
	 * @return void
	 */
	private function refresh_update_data() {
		if ( ! function_exists( 'wp_update_plugins' ) || ! function_exists( 'wp_update_themes' ) ) {
			$update_file = ABSPATH . WPINC . '/update.php';
			if ( is_readable( $update_file ) ) {
				require_once $update_file;
			}
		}

		try {
			if ( function_exists( 'wp_update_plugins' ) ) {
				wp_update_plugins();
			}
			if ( function_exists( 'wp_update_themes' ) ) {
				wp_update_themes();
			}
		} catch ( Throwable $e ) {
			// 外部通信失敗・致命的でないエラー時も処理を継続する。
			unset( $e );
		}
	}

	/**
	 * インストール済みプラグインを走査して行データを生成する。
	 *
	 * @param string $wp_version  現在の WP バージョン。
	 * @param string $php_version 現在の PHP バージョン。
	 * @return array
	 */
	private function scan_plugins( $wp_version, $php_version ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$all_plugins    = get_plugins();
		$active_plugins = (array) get_option( 'active_plugins', array() );
		$updates        = $this->get_plugin_updates();

		$rows = array();
		foreach ( $all_plugins as $plugin_file => $data ) {
			$requires_wp  = isset( $data['RequiresWP'] ) ? trim( (string) $data['RequiresWP'] ) : '';
			$requires_php = isset( $data['RequiresPHP'] ) ? trim( (string) $data['RequiresPHP'] ) : '';
			$update_uri   = isset( $data['UpdateURI'] ) ? trim( (string) $data['UpdateURI'] ) : '';

			$is_active = in_array( $plugin_file, $active_plugins, true );
			if ( ! $is_active && is_multisite() && function_exists( 'is_plugin_active' ) ) {
				$is_active = is_plugin_active( $plugin_file );
			}

			$has_update  = isset( $updates[ $plugin_file ] );
			$new_version = $has_update ? (string) $updates[ $plugin_file ] : '';
			$vendor      = $this->determine_plugin_vendor( $plugin_file, $data, $update_uri );

			$evaluation = $this->determine_status(
				$wp_version,
				$php_version,
				$requires_wp,
				$requires_php,
				$has_update
			);

			$rows[] = array(
				'file'           => $plugin_file,
				'name'           => isset( $data['Name'] ) && '' !== $data['Name'] ? (string) $data['Name'] : $plugin_file,
				'version'        => isset( $data['Version'] ) ? (string) $data['Version'] : '',
				'requires_wp'    => $requires_wp,
				'requires_php'   => $requires_php,
				'update_uri'     => $update_uri,
				'active'         => $is_active,
				'has_update'     => $has_update,
				'new_version'    => $new_version,
				'status'         => $evaluation['status'],
				'reasons'        => $evaluation['reasons'],
				'is_first_party' => $vendor['is_first_party'],
				'vendor'         => $vendor['vendor'],
			);
		}

		// 重要度の高い順 → 名前順で並べ替える。
		usort( $rows, array( $this, 'sort_rows' ) );

		return $rows;
	}

	/**
	 * プラグインが Neutrope 製かどうかを推定する。
	 *
	 * @param string $plugin_file プラグインファイル。
	 * @param array  $data        プラグインヘッダー。
	 * @param string $update_uri  Update URI。
	 * @return array{is_first_party:bool,vendor:string}
	 */
	private function determine_plugin_vendor( $plugin_file, $data, $update_uri ) {
		$author     = isset( $data['Author'] ) ? (string) $data['Author'] : '';
		$author_uri = isset( $data['AuthorURI'] ) ? (string) $data['AuthorURI'] : '';
		$slug       = dirname( (string) $plugin_file );
		if ( '.' === $slug || '' === $slug ) {
			$slug = basename( (string) $plugin_file, '.php' );
		}

		$is_first_party = false;
		$signals        = strtolower( $author . ' ' . $author_uri . ' ' . $update_uri );
		if ( false !== strpos( $signals, 'neutrope' ) ) {
			$is_first_party = true;
		}
		if ( ! $is_first_party && preg_match( '/^(neutrope-|quick-|wp-teenybar|wp-quiz-engine)/', $slug ) ) {
			$is_first_party = true;
		}

		/**
		 * プラグインが自社製かどうかの推定結果を上書きできる。
		 *
		 * @param bool   $is_first_party 推定結果。
		 * @param string $plugin_file    プラグインファイル。
		 * @param array  $data           プラグインヘッダー。
		 */
		$is_first_party = (bool) apply_filters( 'nwpcm_is_first_party', $is_first_party, $plugin_file, $data );

		return array(
			'is_first_party' => $is_first_party,
			'vendor'         => $is_first_party ? 'first_party' : 'third_party',
		);
	}

	/**
	 * キャッシュ済みのプラグイン更新情報（file => new_version）を取得する。
	 *
	 * 外部通信は行わず、保存済みの site transient のみを読む。
	 *
	 * @return array
	 */
	private function get_plugin_updates() {
		$map       = array();
		$transient = get_site_transient( 'update_plugins' );

		if ( $transient && isset( $transient->response ) && is_array( $transient->response ) ) {
			foreach ( $transient->response as $file => $info ) {
				$new_version = '';
				if ( is_object( $info ) && isset( $info->new_version ) ) {
					$new_version = (string) $info->new_version;
				} elseif ( is_array( $info ) && isset( $info['new_version'] ) ) {
					$new_version = (string) $info['new_version'];
				}
				$map[ $file ] = $new_version;
			}
		}

		return $map;
	}

	/**
	 * 1 件のプラグインについて判定ステータスと理由を決定する。
	 *
	 * 重要度: 危険(danger) > 要確認(needs_check) > 注意(caution) > OK。
	 *
	 * - 危険:   稼働環境が要求最低バージョン（Requires WP / Requires PHP）を満たさない。
	 * - 要確認: 互換性を判断する要件メタデータが不足している。
	 * - 注意:   更新が提供されている（適用前の確認対象）。
	 * - OK:     要件を満たし、更新もない。
	 *
	 * @param string $wp_version   現在の WP バージョン。
	 * @param string $php_version  現在の PHP バージョン。
	 * @param string $requires_wp  プラグインが要求する WP 最低バージョン。
	 * @param string $requires_php プラグインが要求する PHP 最低バージョン。
	 * @param bool   $has_update   更新が利用可能か。
	 * @return array{status:string,reasons:array}
	 */
	private function determine_status( $wp_version, $php_version, $requires_wp, $requires_php, $has_update ) {
		$rank = array(
			self::STATUS_OK          => 0,
			self::STATUS_CAUTION     => 1,
			self::STATUS_NEEDS_CHECK => 2,
			self::STATUS_DANGER      => 3,
		);

		$status  = self::STATUS_OK;
		$reasons = array();

		// 危険: 稼働環境が要求最低バージョンを満たさない。
		if ( '' !== $requires_wp && '' !== $wp_version && version_compare( $wp_version, $requires_wp, '<' ) ) {
			$status    = self::STATUS_DANGER;
			$reasons[] = sprintf( '現在の WP %s が要求 %s 未満', $wp_version, $requires_wp );
		}
		if ( '' !== $requires_php && '' !== $php_version && version_compare( $php_version, $requires_php, '<' ) ) {
			$status    = self::STATUS_DANGER;
			$reasons[] = sprintf( '現在の PHP %s が要求 %s 未満', $php_version, $requires_php );
		}

		// 要確認: 互換性を判断するメタデータが不足している。
		if ( '' === $requires_wp || '' === $requires_php ) {
			$missing = array();
			if ( '' === $requires_wp ) {
				$missing[] = 'Requires at least';
			}
			if ( '' === $requires_php ) {
				$missing[] = 'Requires PHP';
			}
			if ( $rank[ self::STATUS_NEEDS_CHECK ] > $rank[ $status ] ) {
				$status = self::STATUS_NEEDS_CHECK;
			}
			$reasons[] = '要件メタデータ不足: ' . implode( ' / ', $missing );
		}

		// 注意: 更新が提供されている。
		if ( $has_update ) {
			if ( $rank[ self::STATUS_CAUTION ] > $rank[ $status ] ) {
				$status = self::STATUS_CAUTION;
			}
			$reasons[] = '更新が利用可能';
		}

		if ( empty( $reasons ) ) {
			$reasons[] = '要件を満たし、更新もありません';
		}

		return array(
			'status'  => $status,
			'reasons' => $reasons,
		);
	}

	/**
	 * usort 用比較関数。重要度の高い順 → 名前順。
	 *
	 * @param array $a 行データ。
	 * @param array $b 行データ。
	 * @return int
	 */
	private function sort_rows( $a, $b ) {
		$rank = array(
			self::STATUS_DANGER      => 0,
			self::STATUS_NEEDS_CHECK => 1,
			self::STATUS_CAUTION     => 2,
			self::STATUS_OK          => 3,
		);

		$ra = isset( $a['status'], $rank[ $a['status'] ] ) ? $rank[ $a['status'] ] : 99;
		$rb = isset( $b['status'], $rank[ $b['status'] ] ) ? $rank[ $b['status'] ] : 99;

		if ( $ra !== $rb ) {
			return $ra - $rb;
		}

		$va = ! empty( $a['is_first_party'] ) ? 0 : 1;
		$vb = ! empty( $b['is_first_party'] ) ? 0 : 1;
		if ( $va !== $vb ) {
			return $va - $vb;
		}

		$na = isset( $a['name'] ) ? (string) $a['name'] : '';
		$nb = isset( $b['name'] ) ? (string) $b['name'] : '';
		return strcasecmp( $na, $nb );
	}

	/**
	 * テーマ情報（現在 / 親 / 子）を取得する。
	 *
	 * @param string $wp_version  現在の WP バージョン。
	 * @param string $php_version 現在の PHP バージョン。
	 * @return array
	 */
	private function scan_themes( $wp_version, $php_version ) {
		$current = wp_get_theme();
		$updates = $this->get_theme_updates();

		$data = array(
			'is_child' => false,
			'current'  => $this->theme_to_array( $current, $updates, $wp_version, $php_version ),
			'parent'   => null,
		);

		$parent = $current->parent();
		if ( $parent instanceof WP_Theme ) {
			$data['is_child'] = true;
			$data['parent']   = $this->theme_to_array( $parent, $updates, $wp_version, $php_version );
		}

		return $data;
	}

	/**
	 * キャッシュ済みのテーマ更新情報（stylesheet => new_version）を取得する。
	 *
	 * 外部通信は行わず、保存済みの site transient のみを読む。
	 *
	 * @return array
	 */
	private function get_theme_updates() {
		$map       = array();
		$transient = get_site_transient( 'update_themes' );

		if ( $transient && isset( $transient->response ) && is_array( $transient->response ) ) {
			foreach ( $transient->response as $stylesheet => $info ) {
				$new_version = '';
				if ( is_array( $info ) && isset( $info['new_version'] ) ) {
					$new_version = (string) $info['new_version'];
				} elseif ( is_object( $info ) && isset( $info->new_version ) ) {
					$new_version = (string) $info->new_version;
				}
				$map[ $stylesheet ] = $new_version;
			}
		}

		return $map;
	}

	/**
	 * WP_Theme を配列に変換する。
	 *
	 * @param WP_Theme|mixed $theme       テーマオブジェクト。
	 * @param array          $updates     stylesheet => new_version の更新マップ。
	 * @param string         $wp_version  現在の WP バージョン。
	 * @param string         $php_version 現在の PHP バージョン。
	 * @return array|null
	 */
	private function theme_to_array( $theme, $updates = array(), $wp_version = '', $php_version = '' ) {
		if ( ! ( $theme instanceof WP_Theme ) ) {
			return null;
		}

		$stylesheet   = (string) $theme->get_stylesheet();
		$requires_wp  = (string) $theme->get( 'RequiresWP' );
		$requires_php = (string) $theme->get( 'RequiresPHP' );
		$has_update   = isset( $updates[ $stylesheet ] );
		$new_version  = $has_update ? (string) $updates[ $stylesheet ] : '';
		$vendor       = $this->determine_theme_vendor( $theme );

		$evaluation = $this->determine_status(
			$wp_version,
			$php_version,
			$requires_wp,
			$requires_php,
			$has_update
		);

		return array(
			'name'           => (string) $theme->get( 'Name' ),
			'version'        => (string) $theme->get( 'Version' ),
			'requires_wp'    => $requires_wp,
			'requires_php'   => $requires_php,
			'template'       => (string) $theme->get_template(),
			'stylesheet'     => $stylesheet,
			'install_status' => (string) $theme->get( 'Status' ),
			'has_update'     => $has_update,
			'new_version'    => $new_version,
			'status'         => $evaluation['status'],
			'reasons'        => $evaluation['reasons'],
			'is_first_party' => $vendor['is_first_party'],
			'vendor'         => $vendor['vendor'],
		);
	}

	/**
	 * テーマが Neutrope 製かどうかを推定する。
	 *
	 * @param WP_Theme $theme テーマオブジェクト。
	 * @return array{is_first_party:bool,vendor:string}
	 */
	private function determine_theme_vendor( WP_Theme $theme ) {
		$author     = (string) $theme->get( 'Author' );
		$author_uri = (string) $theme->get( 'AuthorURI' );
		$stylesheet = (string) $theme->get_stylesheet();
		$template   = (string) $theme->get_template();

		$signals        = strtolower( $author . ' ' . $author_uri . ' ' . $stylesheet . ' ' . $template );
		$is_first_party = false !== strpos( $signals, 'neutrope' );

		/**
		 * テーマが自社製かどうかの推定結果を上書きできる。
		 *
		 * @param bool     $is_first_party 推定結果。
		 * @param WP_Theme $theme          テーマオブジェクト。
		 */
		$is_first_party = (bool) apply_filters( 'nwpcm_is_first_party_theme', $is_first_party, $theme );

		return array(
			'is_first_party' => $is_first_party,
			'vendor'         => $is_first_party ? 'first_party' : 'third_party',
		);
	}
}
