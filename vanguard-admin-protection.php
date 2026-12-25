<?php
/**
 * Plugin Name: Vanguard Admin Protection & Notifications
 * Plugin URI: https://luisescoffie.com/vanguard-admin-protection-notifications-plugin/
 * Description: Advanced protection against unauthorized administrator creation. Includes Restricted Admins management and legal disclaimer.
 * Version: 4.3.0
 * Author: @luisescoffie
 * Author URI: https://luisescoffie.com/
 * Text Domain: vanguard-admin-protection
 * Domain Path: /languages
 * Requires at least: 7.0
 * Requires PHP: 7.4
 * Stable tag: 4.3.0
 * License: GPLv2 or later
 * License URI: http://www.gnu.org/licenses/gpl-2.0.html
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit; // Exit if accessed directly
}

/*
 * ==========================================
 * DEVELOPMENT TRACKING NOTE
 * ==========================================
 * This plugin's architecture, security logic, and "Golden Version" (4.0.x+) 
 * were generated, refined, and optimized using Gemini 3.0 Pro. 
 * This note is kept for future follow-ups and context retention.
 * ==========================================
 */

// Constants
define( 'VANGUARD_AP_VERSION', '4.3.0' );
define( 'VANGUARD_AP_PATH', plugin_dir_path( __FILE__ ) );
define( 'VANGUARD_AP_URL', plugin_dir_url( __FILE__ ) );

/**
 * Tracks whether a privileged operation was initiated internally by Vanguard.
 *
 * @param bool|null $state Optional state to set.
 * @return bool Current internal operation state.
 */
function vanguard_ap_internal_op( $state = null ) {
    static $internal = false;
    if ( null !== $state ) {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace
        $trace       = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 2 );
        $caller_file = isset( $trace[0]['file'] ) ? wp_normalize_path( $trace[0]['file'] ) : '';
        $plugin_root = wp_normalize_path( VANGUARD_AP_PATH );

        if ( '' === $caller_file || 0 !== strpos( $caller_file, $plugin_root ) ) {
            if ( (bool) $state && function_exists( 'vanguard_ap_log_audit' ) ) {
                vanguard_ap_log_audit(
                    'unauthorized_internal_op_attempt',
                    __( 'Blocked unauthorized external attempt to toggle internal operation state.', 'vanguard-admin-protection' ),
                    (int) get_current_user_id(),
                    array( 'caller' => $caller_file )
                );
            }
            return $internal;
        }
        $internal = (bool) $state;
    }
    return $internal;
}

/**
 * Executes a privileged internal callback with the internal operation guard active.
 *
 * @param callable $callback Internal operation callback.
 * @return mixed Callback return value, or null if called from outside the plugin.
 */
function vanguard_ap_run_internal( $callback ) {
    if ( ! is_callable( $callback ) ) {
        return null;
    }
    // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace
    $trace       = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 2 );
    $caller_file = isset( $trace[0]['file'] ) ? wp_normalize_path( $trace[0]['file'] ) : '';
    $plugin_root = wp_normalize_path( VANGUARD_AP_PATH );

    if ( '' === $caller_file || 0 !== strpos( $caller_file, $plugin_root ) ) {
        if ( function_exists( 'vanguard_ap_log_audit' ) ) {
            vanguard_ap_log_audit(
                'unauthorized_internal_op_attempt',
                __( 'Blocked unauthorized external attempt to run an internal operation.', 'vanguard-admin-protection' ),
                (int) get_current_user_id(),
                array( 'caller' => $caller_file )
            );
        }
        return null;
    }

    vanguard_ap_internal_op( true );
    try {
        return call_user_func( $callback );
    } finally {
        vanguard_ap_internal_op( false );
    }
}

/**
 * Checks whether the current user is an explicitly authorized full administrator.
 *
 * @return bool True if current user is in the authorized admins list.
 */
function vanguard_ap_is_current_user_authorized() {
    $current_user_id = (int) get_current_user_id();
    if ( $current_user_id <= 0 ) {
        return false;
    }
    $authorized = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
    return in_array( $current_user_id, $authorized, true );
}

/**
 * Verifies the current logged-in user's password for sensitive actions.
 *
 * @param string $password Plain-text password submitted by the user.
 * @return bool True if the password matches the current user's hash.
 */
function vanguard_ap_verify_current_user_password( $password ) {
    $user = wp_get_current_user();
    if ( ! $user || ! $user->exists() || '' === (string) $password ) {
        return false;
    }
    return (bool) wp_check_password( (string) $password, $user->user_pass, $user->ID );
}

// Add custom cron schedules
add_filter( 'cron_schedules', 'vanguard_ap_custom_cron_schedules' );
function vanguard_ap_custom_cron_schedules( $schedules ) {
    $schedules['thirty_minutes'] = array(
        'interval' => 30 * MINUTE_IN_SECONDS,
        'display'  => __( 'Every 30 Minutes', 'vanguard-admin-protection' ),
    );
    $schedules['three_hourly'] = array(
        'interval' => 3 * HOUR_IN_SECONDS,
        'display'  => __( 'Every 3 Hours', 'vanguard-admin-protection' ),
    );
    $schedules['six_hourly'] = array(
        'interval' => 6 * HOUR_IN_SECONDS,
        'display'  => __( 'Every 6 Hours', 'vanguard-admin-protection' ),
    );
    return $schedules;
}

// Token Migration Routine (Fix for Cron % truncation issues)
add_action( 'plugins_loaded', 'vanguard_ap_migrate_secret_key' );
function vanguard_ap_migrate_secret_key() {
    $key = get_option( 'vanguard_ap_secret_key' );
    if ( $key && preg_match( '/[^a-zA-Z0-9]/', $key ) ) {
        vanguard_ap_run_internal( function() {
            update_option( 'vanguard_ap_secret_key', wp_generate_password( 32, false ) );
        } );
    }
}

// Activation function
register_activation_hook( __FILE__, 'vanguard_ap_activate' );
function vanguard_ap_activate() {
    require_once VANGUARD_AP_PATH . 'includes/database.php';
    
    vanguard_ap_run_internal( function() {
        // Create audit table
        vanguard_ap_create_audit_table();

        // Initialize authorized administrators option with the current user
        $current_user_id = (int) get_current_user_id();
        if ( $current_user_id > 0 ) {
            $authorized_admins = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
            if ( ! in_array( $current_user_id, $authorized_admins, true ) ) {
                $authorized_admins[] = $current_user_id;
                update_option( 'vanguard_ap_authorized_admins', array_unique( $authorized_admins ) );
            }
            if ( ! get_option( 'vanguard_ap_primary_admin_id' ) ) {
                update_option( 'vanguard_ap_primary_admin_id', $current_user_id );
            }
        }

        // Initialize Restricted Admins array
        if ( ! get_option( 'vanguard_ap_restricted_admins' ) ) {
            update_option( 'vanguard_ap_restricted_admins', array() );
        }

        // Initialize pending administrators option
        if ( ! get_option( 'vanguard_ap_pending_admins' ) ) {
            update_option( 'vanguard_ap_pending_admins', array() );
        }

        // Generate secret key
        if ( ! get_option( 'vanguard_ap_secret_key' ) ) {
            update_option( 'vanguard_ap_secret_key', wp_generate_password( 32, false ) );
        }
        
        update_option( 'vanguard_ap_activation_time', current_time( 'mysql' ) );

        if ( ! get_option( 'vanguard_ap_scan_frequency' ) ) {
            update_option( 'vanguard_ap_scan_frequency', 'six_hourly' );
        }
    } );

    vanguard_ap_clear_all_scheduled_events();

    $scan_frequency = get_option( 'vanguard_ap_scan_frequency', 'six_hourly' );
    if ( $scan_frequency !== 'external' && ! wp_next_scheduled( 'vanguard_ap_scheduled_scan' ) ) {
        wp_schedule_event( time(), $scan_frequency, 'vanguard_ap_scheduled_scan' );
    }
}

function vanguard_ap_clear_all_scheduled_events() {
    wp_clear_scheduled_hook( 'vanguard_ap_scheduled_scan' );
    wp_clear_scheduled_hook( 'vanguard_ap_twicedaily_event' ); // Legacy cleanup
}

// Deactivation function
register_deactivation_hook( __FILE__, 'vanguard_ap_deactivate' );
function vanguard_ap_deactivate() {
    vanguard_ap_clear_all_scheduled_events();
    require_once VANGUARD_AP_PATH . 'includes/audit.php';
    vanguard_ap_log_audit( 'plugin_deactivated', __( 'The Vanguard Admin Protection plugin has been deactivated.', 'vanguard-admin-protection' ), get_current_user_id() );
}

// Uninstallation function
register_uninstall_hook( __FILE__, 'vanguard_ap_uninstall' );
function vanguard_ap_uninstall() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';

    vanguard_ap_run_internal( function() use ( $wpdb, $table_name ) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( "DROP TABLE IF EXISTS {$table_name}" );

        delete_option( 'vanguard_ap_authorized_admins' );
        delete_option( 'vanguard_ap_restricted_admins' );
        delete_option( 'vanguard_ap_primary_admin_id' );
        delete_option( 'vanguard_ap_pending_admins' );
        delete_option( 'vanguard_ap_secret_key' );
        delete_option( 'vanguard_ap_activation_time' );
        delete_option( 'vanguard_ap_config_hash' );
        delete_option( 'vanguard_ap_mu_plugins_hash' );
        delete_option( 'vanguard_ap_block_restricted_uploads' );
        delete_option( 'vanguard_ap_scan_frequency' );
        delete_option( 'vanguard_ap_last_scan_time' );
        delete_option( 'vanguard_ap_unlock_uninstall' );
    } );

    vanguard_ap_clear_all_scheduled_events();
}

require_once VANGUARD_AP_PATH . 'includes/audit.php';
require_once VANGUARD_AP_PATH . 'includes/database.php';
require_once VANGUARD_AP_PATH . 'includes/security.php';
require_once VANGUARD_AP_PATH . 'includes/settings.php';

// UI Prevent unauthorized plugin deactivation
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), 'vanguard_ap_disable_deactivation' );
function vanguard_ap_disable_deactivation( $actions ) {
    if ( ! vanguard_ap_is_current_user_authorized() ) {
        if ( isset( $actions['deactivate'] ) ) {
            unset( $actions['deactivate'] );
        }
    }
    return $actions;
}

// Programmatic prevention of early deactivation bypass
add_action( 'deactivate_plugin', 'vanguard_ap_prevent_deactivation_hook', 10, 1 );
function vanguard_ap_prevent_deactivation_hook( $plugin ) {
    if ( $plugin === plugin_basename( __FILE__ ) ) {
        if ( ! vanguard_ap_is_current_user_authorized() ) {
            wp_die( esc_html__( 'You do not have sufficient permissions to deactivate the Vanguard Admin Protection security plugin.', 'vanguard-admin-protection' ) );
        }
    }
}

// Prevent programmatic deletion (UI bulk block included)
add_action( 'admin_init', 'vanguard_ap_prevent_bulk_deletion' );
function vanguard_ap_prevent_bulk_deletion() {
    global $pagenow;
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $action  = isset( $_REQUEST['action'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['action'] ) ) : '';
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $action2 = isset( $_REQUEST['action2'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['action2'] ) ) : '';
    if ( 'plugins.php' === $pagenow && ( 'delete-selected' === $action || 'delete-selected' === $action2 ) ) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $plugins = isset( $_REQUEST['checked'] ) ? array_map( 'sanitize_text_field', wp_unslash( (array) $_REQUEST['checked'] ) ) : array();
        if ( in_array( plugin_basename( __FILE__ ), $plugins, true ) ) {
            $unlock_time = (int) get_option( 'vanguard_ap_unlock_uninstall', 0 );
            $is_unlocked = ( $unlock_time > 0 && time() <= $unlock_time );
            if ( ! $is_unlocked || ! vanguard_ap_is_current_user_authorized() ) {
                wp_die( esc_html__( 'SECURITY PROTECTION ACTIVE: This plugin blocks its own uninstallation. Please go to the plugin settings and activate the "Temporary Unlock" in the Danger Zone, or delete the folder via FTP.', 'vanguard-admin-protection' ) );
            }
        }
    }
}

add_action( 'delete_plugin', 'vanguard_ap_prevent_deletion_hook' );
function vanguard_ap_prevent_deletion_hook( $plugin ) {
    if ( $plugin === plugin_basename( __FILE__ ) ) {
        $unlock_time = (int) get_option( 'vanguard_ap_unlock_uninstall', 0 );
        $is_unlocked = ( $unlock_time > 0 && time() <= $unlock_time );

        if ( ! $is_unlocked || ! vanguard_ap_is_current_user_authorized() ) {
            $message = esc_html__( 'SECURITY PROTECTION ACTIVE: This plugin blocks its own uninstallation from the WordPress interface to prevent privilege escalation attacks.', 'vanguard-admin-protection' ) . '<br><br>';
            $message .= '<strong>' . esc_html__( 'How to delete it?', 'vanguard-admin-protection' ) . '</strong><br>';
            $message .= '1. ' . esc_html__( 'Access the plugin settings and activate the "Temporary Unlock" in the Danger Zone.', 'vanguard-admin-protection' ) . '<br>';
            $message .= '2. ' . esc_html__( 'Or delete the plugin folder via FTP or File Manager on your server.', 'vanguard-admin-protection' );
            
            wp_die( wp_kses_post( $message ), esc_html__( 'Access Denied', 'vanguard-admin-protection' ), array( 'back_link' => true ) );
        }
    }
}

// Prevent unauthorized plugin overwrite via ZIP upload ("Replace current with uploaded")
add_filter( 'upgrader_package_options', 'vanguard_ap_prevent_unauthorized_overwrite' );
function vanguard_ap_prevent_unauthorized_overwrite( $options ) {
    if ( vanguard_ap_is_current_user_authorized() ) {
        return $options;
    }

    $hook_extra = isset( $options['hook_extra'] ) && is_array( $options['hook_extra'] ) ? $options['hook_extra'] : array();
    $is_target_plugin = false;

    if ( isset( $hook_extra['plugin'] ) && plugin_basename( __FILE__ ) === $hook_extra['plugin'] ) {
        $is_target_plugin = true;
    }

    if ( isset( $options['destination'] ) && is_string( $options['destination'] ) && false !== strpos( $options['destination'], 'vanguard-admin-protection' ) ) {
        $is_target_plugin = true;
    }

    if ( $is_target_plugin ) {
        wp_die(
            esc_html__( 'SECURITY PROTECTION ACTIVE: You do not have sufficient permissions to overwrite or replace the Vanguard Admin Protection security plugin.', 'vanguard-admin-protection' ),
            esc_html__( 'Access Denied', 'vanguard-admin-protection' ),
            array( 'back_link' => true )
        );
    }

    return $options;
}

add_filter( 'upgrader_source_selection', 'vanguard_ap_prevent_zip_slug_overwrite', 10, 4 );
function vanguard_ap_prevent_zip_slug_overwrite( $source, $remote_source, $upgrader, $hook_extra = array() ) {
    if ( vanguard_ap_is_current_user_authorized() ) {
        return $source;
    }

    $type = isset( $hook_extra['type'] ) ? $hook_extra['type'] : '';
    if ( 'plugin' === $type && 'vanguard-admin-protection' === basename( untrailingslashit( (string) $source ) ) ) {
        return new WP_Error(
            'vanguard_ap_overwrite_blocked',
            esc_html__( 'SECURITY PROTECTION ACTIVE: You do not have sufficient permissions to overwrite or replace the Vanguard Admin Protection security plugin.', 'vanguard-admin-protection' )
        );
    }

    return $source;
}

// REST API
add_action( 'rest_api_init', 'vanguard_ap_register_rest_routes' );
function vanguard_ap_register_rest_routes() {
    register_rest_route( 'vanguard-admin-protection/v1', '/scan', array(
        'methods'             => array( 'GET', 'POST' ),
        'callback'            => 'vanguard_ap_external_scan_callback',
        'permission_callback' => 'vanguard_ap_rest_permission_check',
    ) );
}

function vanguard_ap_rest_permission_check( WP_REST_Request $request ) {
    $header_token = (string) $request->get_header( 'x-vanguard-token' );
    $token        = ! empty( $header_token ) ? $header_token : (string) $request->get_param( 'token' );
    $secret       = (string) get_option( 'vanguard_ap_secret_key' );
    
    if ( empty( $secret ) || empty( $token ) || ! hash_equals( $secret, $token ) ) {
        return new WP_Error( 'rest_forbidden', esc_html__( 'Invalid or missing security token.', 'vanguard-admin-protection' ), array( 'status' => 403 ) );
    }
    return true;
}

function vanguard_ap_external_scan_callback( WP_REST_Request $request ) {
    require_once VANGUARD_AP_PATH . 'includes/database.php';
    
    if ( ! headers_sent() ) {
        nocache_headers();
    }

    vanguard_ap_mark_scan_execution();
    $removed   = vanguard_ap_cleanup_unauthorized_admins();
    $config_ok = vanguard_ap_verify_config_integrity();
    $mu_ok     = vanguard_ap_verify_mu_plugins_integrity();
    
    $response = rest_ensure_response( array(
        'status'     => 'success',
        'message'    => esc_html__( 'Security scan completed successfully via external trigger.', 'vanguard-admin-protection' ),
        'removed'    => $removed,
        'config'     => $config_ok ? 'ok' : 'modified',
        'mu_plugins' => $mu_ok ? 'ok' : 'modified',
    ) );

    $response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
    $response->header( 'Pragma', 'no-cache' );
    $response->header( 'Expires', 'Wed, 11 Jan 1984 05:00:00 GMT' );
    $response->header( 'X-LiteSpeed-Cache-Control', 'no-cache' );

    return $response;
}
