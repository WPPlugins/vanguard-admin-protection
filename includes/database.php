<?php
if ( ! defined( 'ABSPATH' ) ) exit;

// Create audit table
function vanguard_ap_create_audit_table() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';
    $charset_collate = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE " . esc_sql( $table_name ) . " (
        id BIGINT(20) NOT NULL AUTO_INCREMENT,
        event_type VARCHAR(100) NOT NULL,
        user_id BIGINT(20) NOT NULL,
        target_user_id BIGINT(20) DEFAULT NULL,
        description LONGTEXT NOT NULL,
        ip_address VARCHAR(45) NOT NULL,
        user_agent TEXT NOT NULL,
        event_data LONGTEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY  (id),
        KEY user_id (user_id),
        KEY event_type (event_type),
        KEY created_at (created_at)
    ) $charset_collate;";

    require_once( ABSPATH . 'wp-admin/includes/upgrade.php' );
    dbDelta( $sql );
}

// Verify database integrity
function vanguard_ap_verify_database_integrity() {
    global $wpdb;

    $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
    $restricted = get_option( 'vanguard_ap_restricted_admins', array() );
    
    if ( ! is_array( $authorized ) ) $authorized = array();
    if ( ! is_array( $restricted ) ) $restricted = array();
    
    $safe_admins = array_map( 'intval', array_merge( $authorized, $restricted ) );
    
    // 1. Get via standard WP API (reads from cache if available)
    $wp_admins = get_users( array( 
        'role' => 'administrator', 
        'fields' => 'ID' 
    ) );
    
    // 2. Direct DB query to bypass persistent object caching and catch stealth DB injections
    $capabilities_key = $wpdb->prefix . 'capabilities';
    $user_level_key   = $wpdb->prefix . 'user_level';
    
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $raw_admins = $wpdb->get_col( $wpdb->prepare(
        "SELECT user_id FROM {$wpdb->usermeta} WHERE (meta_key = %s AND meta_value LIKE %s) OR (meta_key = %s AND meta_value = '10')",
        $capabilities_key,
        '%"administrator"%',
        $user_level_key
    ) );
    
    // Merge, sanitize and get unique IDs
    $wp_admins  = array_map( 'intval', $wp_admins );
    $raw_admins = array_map( 'intval', $raw_admins );
    $admins     = array_unique( array_merge( $wp_admins, $raw_admins ) );
    
    $unauthorized = array();
    foreach ( $admins as $admin_id ) {
        if ( ! in_array( $admin_id, $safe_admins, true ) ) {
            $unauthorized[] = $admin_id;
        }
    }
    
    return $unauthorized;
}

// Clean up unauthorized administrators
function vanguard_ap_cleanup_unauthorized_admins() {
    $unauthorized = vanguard_ap_verify_database_integrity();
    $count = 0;
    
    if ( ! empty( $unauthorized ) ) {
        remove_action( 'set_user_role', 'vanguard_ap_block_role_change', 10 );
        
        foreach ( $unauthorized as $user_id ) {
            $user = new WP_User( $user_id );
            $user->set_role( 'subscriber' ); 
            
            /* translators: %1$s: User ID */
            $description_base = __( 'Unauthorized administrator detected in DB (ID: %1$s) and automatically degraded to subscriber.', 'vanguard-admin-protection' );
            vanguard_ap_log_audit( 
                'unauthorized_admin_removed', 
                sprintf( $description_base, $user_id ), 
                0, 
                array( 'target_user' => $user_id ) 
            );
            $count++;
        }
        
        add_action( 'set_user_role', 'vanguard_ap_block_role_change', 10, 3 );
        
        if ( $count > 0 ) {
            /* translators: %1$s: Number of unauthorized administrators */
            $message_base = __( 'Database integrity scan detected %1$s unauthorized administrator(s).', 'vanguard-admin-protection' ) . "\n" . __( 'They have been degraded to subscriber to protect the site.', 'vanguard-admin-protection' );
            vanguard_ap_notify_admins( 
                __( 'Critical Alert: Ghost Administrators Removed', 'vanguard-admin-protection' ), 
                sprintf( $message_base, $count ) 
            );
        }
    }
    
    return $count;
}

// Generate config hash
function vanguard_ap_get_config_hash() {
    $config_path = ABSPATH . 'wp-config.php';
    if ( file_exists( $config_path ) ) {
        return md5_file( $config_path );
    }
    return false;
}

// Verify config integrity
function vanguard_ap_verify_config_integrity() {
    $stored_hash = get_option( 'vanguard_ap_config_hash' );
    $current_hash = vanguard_ap_get_config_hash();
    
    if ( ! $stored_hash && $current_hash ) {
        update_option( 'vanguard_ap_config_hash', $current_hash );
        return true;
    }
    
    if ( $stored_hash && $current_hash && $stored_hash !== $current_hash ) {
        vanguard_ap_log_audit( 
            'config_file_modified', 
            __( 'A modification in the wp-config.php file was detected', 'vanguard-admin-protection' ), 
            0, 
            array() 
        );
        
        vanguard_ap_notify_admins( 
            __( 'Critical Security Alert: wp-config.php Modified', 'vanguard-admin-protection' ), 
            __( 'The integrity hash of your wp-config.php file has changed.', 'vanguard-admin-protection' ) . "\n" . __( 'Verify changes immediately to rule out malicious injections.', 'vanguard-admin-protection' ) 
        );
        
        update_option( 'vanguard_ap_config_hash', $current_hash );
        return false;
    }
    
    return true;
}

function vanguard_ap_mark_scan_execution() {
    update_option( 'vanguard_ap_last_scan_time', time() );
}

add_action( 'vanguard_ap_scheduled_scan', 'vanguard_ap_mark_scan_execution', 5 );
add_action( 'vanguard_ap_scheduled_scan', 'vanguard_ap_cleanup_unauthorized_admins', 10 );
add_action( 'vanguard_ap_scheduled_scan', 'vanguard_ap_verify_config_integrity', 15 );
