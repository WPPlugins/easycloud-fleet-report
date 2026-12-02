<?php
/**
 * Settings screen: endpoint + token, plus "send test report now" and a preview
 * of what would be reported, built only when the administrator asks for it.
 */

defined( 'ABSPATH' ) || exit;

class EasyCloud_Sentinel_Admin {

	/** @var array */
	private $settings;
	/** @var EasyCloud_Sentinel_Collector */
	private $collector;
	/** @var EasyCloud_Sentinel_Reporter */
	private $reporter;
	/** @var array|null The report, built only when the administrator asks for the preview. */
	private $preview = null;

	public function __construct( array $settings, EasyCloud_Sentinel_Collector $collector, EasyCloud_Sentinel_Reporter $reporter ) {
		$this->settings  = $settings;
		$this->collector = $collector;
		$this->reporter  = $reporter;
	}

	public function hooks() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_init', array( $this, 'maybe_send_now' ) );
		add_action( 'admin_init', array( $this, 'maybe_preview' ) );
		add_action( 'admin_init', array( $this, 'privacy_policy_content' ) );
		// options.php checks this capability before saving the settings group.
		add_filter( 'option_page_capability_easycloud_sentinel_group', array( $this, 'capability' ) );
		add_filter(
			'plugin_action_links_' . plugin_basename( EASYCLOUD_SENTINEL_FILE ),
			array( $this, 'settings_link' )
		);
	}

	public function menu() {
		add_management_page(
			__( 'Fleet Report', 'easycloud-fleet-report' ),
			__( 'Fleet Report', 'easycloud-fleet-report' ),
			$this->capability(),
			'easycloud-fleet-report',
			array( $this, 'render' )
		);
		register_setting(
			'easycloud_sentinel_group',
			EASYCLOUD_SENTINEL_OPTION,
			array( 'sanitize_callback' => array( $this, 'sanitize' ) )
		);
	}

	public function settings_link( $links ) {
		$url = admin_url( 'tools.php?page=easycloud-fleet-report' );
		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'easycloud-fleet-report' ) . '</a>' );
		return $links;
	}

	public function sanitize( $input ) {
		$out = array();
		$prev                    = (array) get_option( EASYCLOUD_SENTINEL_OPTION, array() );
		$out['endpoint']         = esc_url_raw( trim( (string) ( $input['endpoint'] ?? '' ) ), array( 'https' ) );
		if ( '' === $out['endpoint'] && '' !== trim( (string) ( $input['endpoint'] ?? '' ) ) ) {
			add_settings_error( 'easycloud_sentinel', 'endpoint', __( 'The endpoint must be an https:// URL. The previous endpoint was kept.', 'easycloud-fleet-report' ) );
			$out['endpoint'] = (string) ( $prev['endpoint'] ?? '' );
		}
		// The token is never printed back into the page. A blank field keeps the
		// saved token; tick "clear" to remove it.
		$new_token               = trim( (string) ( $input['token'] ?? '' ) );
		if ( ! empty( $input['token_clear'] ) ) {
			$out['token'] = '';
		} elseif ( '' !== $new_token ) {
			$out['token'] = $new_token;
		} else {
			$out['token'] = (string) ( $prev['token'] ?? '' );
		}
		$out['site_id']          = sanitize_text_field( $input['site_id'] ?? '' );
		$out['scan_uploads']     = empty( $input['scan_uploads'] ) ? 0 : 1;
		$out['max_upload_files'] = min( 100000, max( 100, (int) ( $input['max_upload_files'] ?? 5000 ) ) );
		$out['max_upload_entries'] = min( 2000000, max( 1000, (int) ( $input['max_upload_entries'] ?? $prev['max_upload_entries'] ?? 200000 ) ) );
		// No field on the screen: keep the saved time limit, 10 seconds unless it was changed.
		$out['max_scan_seconds'] = min( 60, max( 1, (int) ( $prev['max_scan_seconds'] ?? 10 ) ) );
		$out['enabled']          = empty( $input['enabled'] ) ? 0 : 1;
		return $out;
	}

	/**
	 * Capability for the whole screen. The report describes the entire
	 * install and goes wherever the saved endpoint points, so on multisite
	 * viewing it, sending it and changing its destination all take a network
	 * administrator, not a single site's admin.
	 *
	 * @return string
	 */
	public function capability() {
		return is_multisite() ? 'manage_network_options' : 'manage_options';
	}

	/**
	 * Suggested text for the site's privacy policy (Settings > Privacy).
	 */
	public function privacy_policy_content() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		wp_add_privacy_policy_content(
			__( 'EasyCloud Fleet Report', 'easycloud-fleet-report' ),
			wp_kses_post(
				'<p>' . __( 'When a report endpoint is configured, this site sends a report to that endpoint once a day, and whenever an administrator sends one by hand. The report includes the username, email address and registration date of each administrator account, along with technical details about the site. No data about visitors is included.', 'easycloud-fleet-report' ) . '</p>'
			)
		);
	}

	public function maybe_send_now() {
		if ( ! isset( $_POST['easycloud_sentinel_send'] ) ) {
			return;
		}
		if ( ! check_admin_referer( 'easycloud_sentinel_send' ) || ! current_user_can( $this->capability() ) ) {
			return;
		}
		// Nothing is collected when there is nowhere to send it.
		$result = $this->reporter->preflight();
		if ( null === $result ) {
			$result = $this->reporter->send( $this->collector->collect() );
		}
		$type   = $result['ok'] ? 'updated' : 'error';
		add_settings_error( 'easycloud_sentinel', 'sent', $result['message'], $type );
	}

	/**
	 * Builds the report for the preview, only when the administrator pressed the
	 * preview button: collecting it scans the uploads folder, so it never runs
	 * just because the settings screen was opened.
	 */
	public function maybe_preview() {
		if ( ! isset( $_POST['easycloud_sentinel_preview'] ) ) {
			return;
		}
		if ( ! check_admin_referer( 'easycloud_sentinel_preview' ) || ! current_user_can( $this->capability() ) ) {
			return;
		}
		$this->preview = $this->collector->collect();
	}

	public function render() {
		if ( ! current_user_can( $this->capability() ) ) {
			return;
		}
		$s      = $this->settings;
		$last   = $this->reporter->last();
		$report = $this->preview; // null unless the preview button was pressed
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'EasyCloud Fleet Report', 'easycloud-fleet-report' ); ?></h1>
			<?php settings_errors( 'easycloud_sentinel' ); ?>

			<div class="card" style="max-width:640px;">
				<h2><?php esc_html_e( 'Last report', 'easycloud-fleet-report' ); ?></h2>
				<?php if ( $last ) : ?>
					<p>
						<strong style="color:<?php echo esc_attr( $last['ok'] ? '#00a32a' : '#d63638' ); ?>">
							<?php echo $last['ok'] ? esc_html__( 'OK', 'easycloud-fleet-report' ) : esc_html__( 'FAILED', 'easycloud-fleet-report' ); ?>
						</strong>
						&mdash; <?php echo esc_html( $last['message'] ); ?>
						(<?php echo esc_html( $last['code'] ); ?>)
						<?php
						/* translators: %s: a length of time, such as "5 mins" */
						echo esc_html( sprintf( __( '%s ago', 'easycloud-fleet-report' ), human_time_diff( $last['at'] ) ) );
						?>
					</p>
				<?php else : ?>
					<p><?php esc_html_e( 'No report has been sent yet.', 'easycloud-fleet-report' ); ?></p>
				<?php endif; ?>
				<form method="post">
					<?php wp_nonce_field( 'easycloud_sentinel_send' ); ?>
					<input type="submit" name="easycloud_sentinel_send" class="button button-secondary" value="<?php esc_attr_e( 'Send report now', 'easycloud-fleet-report' ); ?>">
				</form>
			</div>

			<form method="post" action="options.php">
				<?php settings_fields( 'easycloud_sentinel_group' ); ?>
				<h2><?php esc_html_e( 'Settings', 'easycloud-fleet-report' ); ?></h2>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php esc_html_e( 'Enabled', 'easycloud-fleet-report' ); ?></th>
						<td><label><input type="checkbox" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[enabled]" value="1" <?php checked( $s['enabled'] ); ?>> <?php esc_html_e( 'Send daily reports', 'easycloud-fleet-report' ); ?></label></td>
					</tr>
					<tr>
						<th scope="row"><label for="ecs_endpoint"><?php esc_html_e( 'Central endpoint URL', 'easycloud-fleet-report' ); ?></label></th>
						<td><input type="url" id="ecs_endpoint" class="regular-text" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[endpoint]" value="<?php echo esc_attr( $s['endpoint'] ); ?>" placeholder="https://example.com/fleet-report">
						<p class="description"><?php esc_html_e( 'Reports go only to this address. Each one contains the site address, the WordPress, PHP and database versions, the installed plugins and themes, the username, email address and registration date of every administrator, the hardening settings and the uploads scan result. Nothing is sent until an endpoint and a token are saved. The preview at the bottom of this screen shows exactly what is sent.', 'easycloud-fleet-report' ); ?></p></td>
					</tr>
					<tr>
						<th scope="row"><label for="ecs_token"><?php esc_html_e( 'Bearer token', 'easycloud-fleet-report' ); ?></label></th>
						<td><input type="password" id="ecs_token" class="regular-text" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[token]" value="" autocomplete="new-password" placeholder="<?php echo esc_attr( '' !== (string) $s['token'] ? __( 'Saved. Leave blank to keep it.', 'easycloud-fleet-report' ) : '' ); ?>">
						<?php if ( '' !== (string) $s['token'] ) : ?>
							<label><input type="checkbox" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[token_clear]" value="1"> <?php esc_html_e( 'Clear the saved token', 'easycloud-fleet-report' ); ?></label>
						<?php endif; ?>
						<p class="description"><?php esc_html_e( 'Shared secret; the central endpoint validates it in constant time. It is not shown again after saving.', 'easycloud-fleet-report' ); ?></p></td>
					</tr>
					<tr>
						<th scope="row"><label for="ecs_site"><?php esc_html_e( 'Site ID', 'easycloud-fleet-report' ); ?></label></th>
						<td><input type="text" id="ecs_site" class="regular-text" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[site_id]" value="<?php echo esc_attr( $s['site_id'] ); ?>" placeholder="<?php echo esc_attr( $this->collector->site_id() ); ?>"></td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Uploads scan', 'easycloud-fleet-report' ); ?></th>
						<td>
							<label><input type="checkbox" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[scan_uploads]" value="1" <?php checked( $s['scan_uploads'] ); ?>> <?php esc_html_e( 'Scan uploads for suspicious PHP', 'easycloud-fleet-report' ); ?></label>
							<br><label><?php esc_html_e( 'Max PHP files read:', 'easycloud-fleet-report' ); ?>
							<input type="number" min="100" max="100000" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[max_upload_files]" value="<?php echo esc_attr( $s['max_upload_files'] ); ?>"></label>
							<br><label><?php esc_html_e( 'Max files and folders visited:', 'easycloud-fleet-report' ); ?>
							<input type="number" min="1000" max="2000000" name="<?php echo esc_attr( EASYCLOUD_SENTINEL_OPTION ); ?>[max_upload_entries]" value="<?php echo esc_attr( $s['max_upload_entries'] ); ?>"></label>
							<p class="description"><?php
							/* translators: %d: a number of seconds */
							echo esc_html( sprintf( __( 'The scan stops at whichever limit comes first, or after about %d seconds, and the report then says the scan is incomplete.', 'easycloud-fleet-report' ), min( 60, max( 1, (int) $s['max_scan_seconds'] ) ) ) );
							?></p>
						</td>
					</tr>
				</table>
				<?php submit_button(); ?>
			</form>

			<h2><?php esc_html_e( 'Report preview', 'easycloud-fleet-report' ); ?></h2>
			<p class="description"><?php esc_html_e( 'Exactly what would be POSTed to the central endpoint (token not included). Building it scans the uploads folder, so it is built only when you ask.', 'easycloud-fleet-report' ); ?></p>
			<form method="post">
				<?php wp_nonce_field( 'easycloud_sentinel_preview' ); ?>
				<input type="submit" name="easycloud_sentinel_preview" class="button button-secondary" value="<?php esc_attr_e( 'Build report preview', 'easycloud-fleet-report' ); ?>">
			</form>
			<?php if ( null !== $report ) : ?>
				<textarea readonly rows="18" class="large-text code"><?php echo esc_textarea( wp_json_encode( $report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ); ?></textarea>
			<?php endif; ?>
		</div>
		<?php
	}
}
