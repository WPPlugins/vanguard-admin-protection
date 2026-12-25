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
    
    // 2. Direct DB query to bypass persistent object caching and catch stealth DB injections or shadow admin caps
    $capabilities_key = $wpdb->get_blog_prefix() . 'capabilities';
    $user_level_key   = $wpdb->get_blog_prefix() . 'user_level';
    
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $raw_admins = $wpdb->get_col( $wpdb->prepare(
        "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE (meta_key = %s AND (meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s)) OR (meta_key = %s AND CAST(meta_value AS UNSIGNED) >= 8)",
        $capabilities_key,
        '%"administrator"%',
        '%"manage_options"%',
        '%"promote_users"%',
        '%"activate_plugins"%',
        '%"install_plugins"%',
        $user_level_key
    ) );
    
    // Merge, sanitize and get unique IDs
    $wp_admins  = array_map( 'intval', $wp_admins );
    $raw_admins = array_map( 'intval', $raw_admins );
    $super_ids  = array();
    if ( is_multisite() && function_exists( 'get_super_admins' ) ) {
        foreach ( get_super_admins() as $super_login ) {
            $super_user = get_user_by( 'login', $super_login );
            if ( $super_user ) {
                $super_ids[] = (int) $super_user->ID;
            }
        }
    }
    $admins = array_unique( array_merge( $wp_admins, $raw_admins, $super_ids ) );
    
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
        vanguard_ap_run_internal( function() use ( $unauthorized, &$count ) {
            foreach ( $unauthorized as $user_id ) {
                if ( is_multisite() && function_exists( 'revoke_super_admin' ) && is_super_admin( $user_id ) ) {
                    revoke_super_admin( $user_id );
                }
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
        } );
        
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

// Locate wp-config.php (supports standard ABSPATH and hardened parent directory)
function vanguard_ap_get_config_path() {
    $standard_path = ABSPATH . 'wp-config.php';
    if ( file_exists( $standard_path ) ) {
        return $standard_path;
    }
    $parent_path = dirname( untrailingslashit( ABSPATH ) ) . '/wp-config.php';
    if ( file_exists( $parent_path ) && ! file_exists( dirname( untrailingslashit( ABSPATH ) ) . '/wp-settings.php' ) ) {
        return $parent_path;
    }
    return false;
}

// Generate config hash (SHA-256)
function vanguard_ap_get_config_hash() {
    $config_path = vanguard_ap_get_config_path();
    if ( $config_path ) {
        return hash_file( 'sha256', $config_path );
    }
    return false;
}

// Verify config integrity
function vanguard_ap_verify_config_integrity() {
    $stored_hash  = get_option( 'vanguard_ap_config_hash' );
    $current_hash = vanguard_ap_get_config_hash();
    
    if ( ! $stored_hash && $current_hash ) {
        vanguard_ap_run_internal( function() use ( $current_hash ) {
            update_option( 'vanguard_ap_config_hash', $current_hash );
        } );
        return true;
    }

    // Seamless migration from legacy 32-char MD5 hashes to SHA-256 without false alerts
    if ( is_string( $stored_hash ) && 32 === strlen( $stored_hash ) && $current_hash ) {
        $config_path = vanguard_ap_get_config_path();
        if ( $config_path && hash_equals( $stored_hash, md5_file( $config_path ) ) ) {
            vanguard_ap_run_internal( function() use ( $current_hash ) {
                update_option( 'vanguard_ap_config_hash', $current_hash );
            } );
            return true;
        }
    }
    
    if ( $stored_hash && $current_hash && ! hash_equals( (string) $stored_hash, (string) $current_hash ) ) {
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
        
        vanguard_ap_run_internal( function() use ( $current_hash ) {
            update_option( 'vanguard_ap_config_hash', $current_hash );
        } );
        return false;
    }
    
    return true;
}

function vanguard_ap_get_mu_plugins_manifest() {
    if ( ! defined( 'WPMU_PLUGIN_DIR' ) || ! is_dir( WPMU_PLUGIN_DIR ) ) {
        return array();
    }
    $manifest = array();
    $files    = glob( trailingslashit( WPMU_PLUGIN_DIR ) . '*.php' );
    if ( is_array( $files ) ) {
        foreach ( $files as $file ) {
            if ( is_file( $file ) && is_readable( $file ) ) {
                $manifest[ basename( $file ) ] = hash_file( 'sha256', $file );
            }
        }
    }
    ksort( $manifest );
    return $manifest;
}

function vanguard_ap_verify_mu_plugins_integrity() {
    $current = vanguard_ap_get_mu_plugins_manifest();
    $stored  = get_option( 'vanguard_ap_mu_plugins_hash', null );

    if ( ! is_array( $stored ) ) {
        vanguard_ap_run_internal( function() use ( $current ) {
            update_option( 'vanguard_ap_mu_plugins_hash', $current );
        } );
        return true;
    }

    $added    = array_keys( array_diff_key( $current, $stored ) );
    $removed  = array_keys( array_diff_key( $stored, $current ) );
    $modified = array();

    foreach ( $current as $fname => $hash ) {
        if ( isset( $stored[ $fname ] ) && ! hash_equals( (string) $stored[ $fname ], (string) $hash ) ) {
            $modified[] = $fname;
        }
    }

    if ( ! empty( $added ) || ! empty( $removed ) || ! empty( $modified ) ) {
        $details = array();
        if ( ! empty( $added ) ) {
            $details[] = 'added: ' . implode( ', ', $added );
        }
        if ( ! empty( $modified ) ) {
            $details[] = 'modified: ' . implode( ', ', $modified );
        }
        if ( ! empty( $removed ) ) {
            $details[] = 'removed: ' . implode( ', ', $removed );
        }

        vanguard_ap_log_audit(
            'mu_plugins_modified',
            sprintf(
                /* translators: %s: Summary of changed mu-plugins files */
                __( 'Changes detected in wp-content/mu-plugins (%s).', 'vanguard-admin-protection' ),
                implode( '; ', $details )
            ),
            0,
            array(
                'added'    => $added,
                'modified' => $modified,
                'removed'  => $removed,
            )
        );

        vanguard_ap_notify_admins(
            __( 'Critical Security Alert: mu-plugins Modified', 'vanguard-admin-protection' ),
            sprintf(
                /* translators: %s: Summary of changed mu-plugins files */
                __( 'A modification in wp-content/mu-plugins was detected (%s). Verify immediately to rule out malicious backdoors.', 'vanguard-admin-protection' ),
                implode( '; ', $details )
            )
        );

        vanguard_ap_run_internal( function() use ( $current ) {
            update_option( 'vanguard_ap_mu_plugins_hash', $current );
        } );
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
add_action( 'vanguard_ap_scheduled_scan', 'vanguard_ap_verify_mu_plugins_integrity', 20 );
