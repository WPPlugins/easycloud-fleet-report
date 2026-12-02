<?php
/**
 * Remove the plugin's options and unschedule its cron on uninstall.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'easycloud_sentinel_settings' );
delete_option( 'easycloud_sentinel_last' );

$easycloud_sentinel_ts = wp_next_scheduled( 'easycloud_sentinel_report' );
if ( $easycloud_sentinel_ts ) {
	wp_unschedule_event( $easycloud_sentinel_ts, 'easycloud_sentinel_report' );
}
