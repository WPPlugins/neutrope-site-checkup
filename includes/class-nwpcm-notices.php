<?php
/**
 * 管理画面通知（admin notice）。
 *
 * - キャッシュ済みの診断結果を「読むだけ」。重い外部通信は行わない。
 * - 危険 / 要確認 がある場合のみ通知を表示する。
 * - 当プラグインの診断ページ自身では要約を表示済みのため通知は出さない。
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * 管理画面通知。
 */
class NWPCM_Notices {

	/**
	 * リポジトリ。
	 *
	 * @var NWPCM_Repository
	 */
	private $repository;

	/**
	 * コンストラクタ。
	 *
	 * @param NWPCM_Repository $repository リポジトリ。
	 */
	public function __construct( NWPCM_Repository $repository ) {
		$this->repository = $repository;
	}

	/**
	 * 条件を満たす場合のみ通知を描画する。
	 *
	 * @return void
	 */
	public function maybe_render() {
		// 権限のないユーザーには表示しない。
		if ( ! current_user_can( NWPCM_Admin_Page::CAPABILITY ) ) {
			return;
		}

		// 当プラグインの診断ページでは要約を表示済みなので通知は出さない。
		if ( function_exists( 'get_current_screen' ) ) {
			$screen = get_current_screen();
			if ( $screen && 'tools_page_' . NWPCM_Admin_Page::MENU_SLUG === $screen->id ) {
				return;
			}
		}

		$result = $this->repository->get_result();
		if ( ! $result || empty( $result['summary'] ) || ! is_array( $result['summary'] ) ) {
			return;
		}

		$summary = $result['summary'];
		$danger  = isset( $summary[ NWPCM_Scanner::STATUS_DANGER ] ) ? (int) $summary[ NWPCM_Scanner::STATUS_DANGER ] : 0;
		$needs   = isset( $summary[ NWPCM_Scanner::STATUS_NEEDS_CHECK ] ) ? (int) $summary[ NWPCM_Scanner::STATUS_NEEDS_CHECK ] : 0;

		// 危険 / 要確認 が 1 件もなければ通知しない。
		if ( $danger < 1 && $needs < 1 ) {
			return;
		}

		$class = $danger > 0 ? 'notice-error' : 'notice-warning';
		$url   = admin_url( 'tools.php?page=' . NWPCM_Admin_Page::MENU_SLUG );

		$message = sprintf(
			/* translators: 1: 危険件数, 2: 要確認件数 */
			__( 'Plugins requiring attention: %1$d critical / %2$d needing review.', 'neutrope-site-checkup' ),
			$danger,
			$needs
		);

		echo '<div class="notice ' . esc_attr( $class ) . '">';
		echo '<p><strong>' . esc_html__( 'Neutrope Site Checkup', 'neutrope-site-checkup' ) . '</strong> — ';
		echo esc_html( $message ) . ' ';
		echo '<a href="' . esc_url( $url ) . '">' . esc_html__( 'View details', 'neutrope-site-checkup' ) . '</a>';
		echo '</p></div>';
	}
}
