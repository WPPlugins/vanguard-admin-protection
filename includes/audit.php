<?php
if ( ! defined( 'ABSPATH' ) ) exit;

// Get Real IP
function vanguard_ap_get_client_ip() {
    $candidates = array();
    if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
        $candidates[] = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
    }
    if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
        $candidates[] = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
    }
    if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
        $ips = explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) );
        $candidates[] = trim( $ips[0] );
    }
    if ( ! empty( $_SERVER['HTTP_CLIENT_IP'] ) ) {
        $candidates[] = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CLIENT_IP'] ) );
    }
    foreach ( $candidates as $candidate ) {
        if ( filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
            return $candidate;
        }
    }
    return '127.0.0.1';
}

// Log to audit
function vanguard_ap_log_audit( $event_type, $description, $user_id = 0, $event_data = array() ) {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';
    
    $target_user_id = isset($event_data['target_user']) ? absint($event_data['target_user']) : null;
    
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
    $wpdb->insert(
        $table_name,
        array(
            'event_type'     => sanitize_text_field( $event_type ),
            'user_id'        => absint( $user_id ),
            'target_user_id' => $target_user_id,
            'description'    => sanitize_textarea_field( $description ),
            'ip_address'     => vanguard_ap_get_client_ip(),
            'user_agent'     => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : __( 'Unknown', 'vanguard-admin-protection' ),
            'event_data'     => wp_json_encode( $event_data ),
            'created_at'     => current_time( 'mysql' )
        ),
        array( '%s', '%d', '%d', '%s', '%s', '%s', '%s', '%s' )
    );

    /**
     * Action hook after an audit log is recorded.
     * Useful for Pro notifications (Slack, Telegram, etc.)
     */
    do_action( 'vanguard_ap_log_audit_event', $event_type, $description, $user_id, $event_data, vanguard_ap_get_client_ip() );

    // Maintenance: clean up records older than 90 days
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    $wpdb->query( $wpdb->prepare( "DELETE FROM {$table_name} WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', strtotime( '-90 days', current_time( 'timestamp' ) ) ) ) );
}

// Get logs
function vanguard_ap_get_audit_logs( $limit = 50, $offset = 0, $event_filter = '' ) {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';
    
    $limit = absint( $limit );
    $offset = absint( $offset );
    
    if ( ! empty( $event_filter ) ) {
        $event_filter = sanitize_text_field( $event_filter );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table_name} WHERE event_type = %s ORDER BY created_at DESC LIMIT %d OFFSET %d", $event_filter, $limit, $offset ) );
    }
    
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table_name} ORDER BY created_at DESC LIMIT %d OFFSET %d", $limit, $offset ) );
}

// Count logs
function vanguard_ap_count_audit_logs( $event_type = '' ) {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';
    
    if ( ! empty( $event_type ) ) {
        $event_type = sanitize_text_field( $event_type );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table_name} WHERE event_type = %s", $event_type ) );
    }
    
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    return $wpdb->get_var( "SELECT COUNT(*) FROM {$table_name}" );
}

// Get statistics
function vanguard_ap_get_security_stats() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';
    
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    $last_event = $wpdb->get_var( "SELECT created_at FROM {$table_name} ORDER BY created_at DESC LIMIT 1" );
    
    return array(
        'total_events'          => vanguard_ap_count_audit_logs(),
        'unauthorized_attempts' => vanguard_ap_count_audit_logs('unauthorized_create_users_attempt'),
        'promotion_attempts'    => vanguard_ap_count_audit_logs('unauthorized_promote_users_attempt'),
        'blocked_admins'        => vanguard_ap_count_audit_logs('unauthorized_admin_promotion_blocked'),
        'detected_admins'       => vanguard_ap_count_audit_logs('unauthorized_admin_removed'),
        'rejected_promotions'   => vanguard_ap_count_audit_logs('admin_promotion_rejected'),
        'last_event'            => $last_event ? $last_event : __( 'None', 'vanguard-admin-protection' )
    );
}

// Export logs
function vanguard_ap_export_audit_logs( $format = 'csv' ) {
    if ( ! current_user_can( 'manage_options' ) || ! vanguard_ap_is_current_user_authorized() ) {
        return;
    }
    
    $logs = vanguard_ap_get_audit_logs( 5000 );
    
    if ( $format === 'csv' ) {
        header( 'Content-Type: text/csv; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename=vanguard-admin-protection-audit-' . gmdate('Y-m-d') . '.csv' );
        
        $output = fopen( 'php://output', 'w' );
        fputcsv( $output, array( 
            __( 'ID', 'vanguard-admin-protection' ), 
            __( 'Event Type', 'vanguard-admin-protection' ), 
            __( 'User ID', 'vanguard-admin-protection' ), 
            __( 'Description', 'vanguard-admin-protection' ), 
            __( 'IP', 'vanguard-admin-protection' ), 
            __( 'Date', 'vanguard-admin-protection' ) 
        ) );
        
        foreach ( $logs as $log ) {
            $row = array(
                $log->id,
                $log->event_type,
                $log->user_id,
                $log->description,
                $log->ip_address,
                $log->created_at
            );

            // Prevent CSV Injection (Formula Injection)
            $row = array_map( function( $field ) {
                if ( preg_match( '/^[=\-+@]/', (string) $field ) ) {
                    return "'" . $field;
                }
                return $field;
            }, $row );
            
            fputcsv( $output, $row );
        }
        
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        fclose( $output ); 
        exit;
    }
}

function vanguard_ap_delete_all_audit_logs() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'vanguard_ap_audit';

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    $deleted_rows = $wpdb->query( "TRUNCATE TABLE {$table_name}" );

    /* translators: %1$s: User ID */
    $description_base = __( 'All audit logs were deleted by user ID %1$s.', 'vanguard-admin-protection' );
    vanguard_ap_log_audit( 
        'audit_logs_deleted', 
        sprintf( $description_base, get_current_user_id() ), 
        get_current_user_id() 
    );

    return $deleted_rows;
}

// Notify Authorized Administrators
function vanguard_ap_notify_admins( $subject, $message ) {
    $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
    if ( empty( $authorized ) ) return;
    
    $site_name = get_bloginfo( 'name' );
    $site_url = get_bloginfo( 'url' );
    
    /* translators: %1$s: Site name, %2$s: Site URL */
    $body_header_base = __( 'Vanguard Admin Protection Notification on: %1$s (%2$s)', 'vanguard-admin-protection' ) . "\n\n";
    $body = sprintf( $body_header_base, $site_name, $site_url );
    $body .= "$message\n\n";
    /* translators: %1$s: Current date and time */
    $body_date_base = __( 'Date: %1$s', 'vanguard-admin-protection' ) . "\n\n";
    $body .= sprintf( $body_date_base, current_time( 'mysql' ) );
    $body .= __( 'Please access your control panel to review the full logs.', 'vanguard-admin-protection' ) . "\n";
    
    foreach ( $authorized as $admin_id ) {
        $user = get_userdata( $admin_id );
        if ( $user && is_email( $user->user_email ) ) {
            /* translators: %1$s: Email subject */
            $email_subject_base = __( '[Vanguard Admin Protection] %1$s', 'vanguard-admin-protection' );
            wp_mail( $user->user_email, sprintf( $email_subject_base, $subject ), $body );
        }
    }
    
    /**
     * Action hook after notifying authorized administrators via email.
     */
    do_action( 'vanguard_ap_after_notify_admins', $subject, $message, $body );
}

// ==========================================
// Automatic Activity Hooks
// ==========================================
add_action( 'wp_login', 'vanguard_ap_log_login', 10, 2 );
function vanguard_ap_log_login( $user_login, $user ) {
    /* translators: %1$s: User login name */
    $description_base = __( 'Session started by %1$s', 'vanguard-admin-protection' );
    vanguard_ap_log_audit( 'user_login', sprintf( $description_base, $user_login ), $user->ID );
}

add_action( 'wp_logout', 'vanguard_ap_log_logout' );
function vanguard_ap_log_logout() {
    $user_id = get_current_user_id();
    if ( $user_id ) {
        vanguard_ap_log_audit( 'user_logout', __( 'Logout', 'vanguard-admin-protection' ), $user_id );
    }
}

add_action( 'user_register', 'vanguard_ap_log_user_creation' );
function vanguard_ap_log_user_creation( $user_id ) {
    /* translators: %1$s: User ID */
    $description_base = __( 'New user registered or created (ID: %1$s)', 'vanguard-admin-protection' );
    vanguard_ap_log_audit( 
        'user_created', 
        sprintf( $description_base, $user_id ), 
        get_current_user_id(), 
        array( 'target_user' => $user_id ) 
    );
}
