<?php
/**
 * Plugin Name:       EasyCloud Fleet Report
 * Plugin URI:        https://easycloud.ws/fleet-report
 * Description:       Sends a daily security report about this site to an HTTPS endpoint you run: plugin and theme inventory, administrator accounts, hardening settings and a bounded scan of the uploads folder. Nothing is sent until you save an endpoint and a token.
 * Version:           1.1.2
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Easy Cloud Solutions
 * Author URI:        https://easycloudsolutions.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       easycloud-fleet-report
 *
 * Design: the site does cheap, read-only collection and posts a compact JSON
 * report to an endpoint the owner configures. Anything expensive, such as
 * vulnerability matching or comparing administrators over time, happens at
 * that endpoint, so nothing heavy runs on the site.
 *
 * Internal names (constants, classes, options, the cron hook and the
 * User-Agent) keep the names from before 1.1.0, so existing installs keep
 * their settings when they move to this folder.
 */

defined( 'ABSPATH' ) || exit;

define( 'EASYCLOUD_SENTINEL_VERSION', '1.1.2' );
define( 'EASYCLOUD_SENTINEL_FILE', __FILE__ );
define( 'EASYCLOUD_SENTINEL_DIR', plugin_dir_path( __FILE__ ) );
define( 'EASYCLOUD_SENTINEL_OPTION', 'easycloud_sentinel_settings' );
define( 'EASYCLOUD_SENTINEL_CRON', 'easycloud_sentinel_report' );

require_once EASYCLOUD_SENTINEL_DIR . 'includes/class-collector.php';
require_once EASYCLOUD_SENTINEL_DIR . 'includes/class-reporter.php';
require_once EASYCLOUD_SENTINEL_DIR . 'includes/class-admin.php';

function easycloud_sentinel_default_settings() {
	return array(
		'endpoint'        => '',   // no default: nothing is sent until the owner saves one
		'token'           => '',   // bearer token, matched server-side with hash_equals
		'site_id'         => '',   // optional stable id; defaults to home host
		'scan_uploads'    => 1,
		'max_upload_files'=> 5000, // PHP files the uploads scan reads
		'max_upload_entries' => 200000, // files and folders of any kind the scan visits
		'max_scan_seconds'   => 10,     // time the uploads scan may take
		'enabled'         => 1,
	);
}

function easycloud_sentinel_get_settings() {
	$saved = get_option( EASYCLOUD_SENTINEL_OPTION, array() );
	return wp_parse_args( is_array( $saved ) ? $saved : array(), easycloud_sentinel_default_settings() );
}

function easycloud_sentinel_boot() {
	$settings  = easycloud_sentinel_get_settings();
	$collector = new EasyCloud_Sentinel_Collector( $settings );
	$reporter  = new EasyCloud_Sentinel_Reporter( $settings );

	if ( is_admin() ) {
		( new EasyCloud_Sentinel_Admin( $settings, $collector, $reporter ) )->hooks();
	}

	// Scheduled daily push.
	add_action( EASYCLOUD_SENTINEL_CRON, function () use ( $settings, $collector, $reporter ) {
		if ( empty( $settings['enabled'] ) ) {
			return;
		}
		// Nothing is collected, and uploads are not scanned, when there is nowhere to send it.
		if ( null !== $reporter->preflight() ) {
			return;
		}
		$reporter->send( $collector->collect() );
	} );
}
add_action( 'plugins_loaded', 'easycloud_sentinel_boot' );

register_activation_hook( __FILE__, function () {
	add_option( EASYCLOUD_SENTINEL_OPTION, easycloud_sentinel_default_settings() );
	if ( ! wp_next_scheduled( EASYCLOUD_SENTINEL_CRON ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', EASYCLOUD_SENTINEL_CRON );
	}
} );

register_deactivation_hook( __FILE__, function () {
	$ts = wp_next_scheduled( EASYCLOUD_SENTINEL_CRON );
	if ( $ts ) {
		wp_unschedule_event( $ts, EASYCLOUD_SENTINEL_CRON );
	}
} );
