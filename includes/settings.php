<?php
if ( ! defined( 'ABSPATH' ) ) exit;

// Register Menus
add_action( 'admin_menu', 'vanguard_ap_menu' );
function vanguard_ap_menu() {
    add_menu_page(
        __( 'Vanguard Admin Protection', 'vanguard-admin-protection' ),
        __( 'Vanguard Admin Protection', 'vanguard-admin-protection' ),
        'manage_options',
        'vanguard-admin-protection',
        'vanguard_ap_main_tabbed_page',
        'dashicons-shield',
        80
    );

    add_submenu_page(
        'vanguard-admin-protection',
        __( 'Audit Logs', 'vanguard-admin-protection' ),
        __( 'Audit', 'vanguard-admin-protection' ),
        'manage_options',
        'vanguard-admin-protection-audit',
        'vanguard_ap_audit_page'
    );
}

// Enqueue Styles and Scripts
add_action( 'admin_enqueue_scripts', 'vanguard_ap_enqueue_assets' );
function vanguard_ap_enqueue_assets( $hook ) {
    if ( strpos( $hook, 'vanguard-admin-protection' ) !== false ) {
        wp_enqueue_style( 'vanguard-admin-protection-css', VANGUARD_AP_URL . 'assets/admin.css', array(), VANGUARD_AP_VERSION );
        wp_enqueue_script( 'vanguard-admin-protection-js', VANGUARD_AP_URL . 'assets/admin.js', array(), VANGUARD_AP_VERSION, true );
        wp_localize_script( 'vanguard-admin-protection-js', 'vanguard_ap_admin_js_vars', array(
            'show_troubleshooting' => __( 'Show Troubleshooting Guide', 'vanguard-admin-protection' ),
            'hide_troubleshooting' => __( 'Hide Troubleshooting Guide', 'vanguard-admin-protection' )
        ) );
    }
}

// Main function for the tabbed page
function vanguard_ap_main_tabbed_page() {
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'vanguard-admin-protection' ) );
    }

    $current_user_id   = (int) get_current_user_id();
    $primary_admin_id  = absint( get_option( 'vanguard_ap_primary_admin_id', 0 ) );
    $authorized_admins = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );

    $is_primary_admin      = ( $current_user_id === $primary_admin_id && 0 !== $primary_admin_id );
    $is_authorized_by_list = in_array( $current_user_id, $authorized_admins, true );

    if ( $is_primary_admin ) {
        if ( ! $is_authorized_by_list ) {
            $authorized_admins[] = $current_user_id;
            vanguard_ap_run_internal( function() use ( $authorized_admins ) {
                update_option( 'vanguard_ap_authorized_admins', array_unique( $authorized_admins ) );
            } );
            vanguard_ap_log_audit( 'primary_admin_reauthorized', __( 'The primary administrator was automatically re-authorized.', 'vanguard-admin-protection' ), $current_user_id );
            echo '<div class="notice notice-success"><p><strong>' . esc_html__( 'Welcome!', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'You have been automatically re-authorized as the primary administrator.', 'vanguard-admin-protection' ) . '</p></div>';
        }
    } else {
        if ( ! $is_authorized_by_list ) {
            $primary_admin_user = get_userdata( $primary_admin_id );
            $primary_admin_name = __( 'the primary administrator', 'vanguard-admin-protection' );
            if ( $primary_admin_user && is_object( $primary_admin_user ) && property_exists( $primary_admin_user, 'user_login' ) ) {
                $primary_admin_name = $primary_admin_user->user_login;
            }

            /* translators: %1$s: Primary administrator's username */
            $message_base = __( 'You are not authorized to configure the Vanguard Admin Protection plugin. Only explicitly authorized administrators can access this section. Please contact %1$s to request access.', 'vanguard-admin-protection' );
            wp_die( esc_html( sprintf( $message_base, esc_html($primary_admin_name) ) ) );
        }
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $current_tab = isset( $_GET['tab'] ) ? sanitize_text_field( wp_unslash( $_GET['tab'] ) ) : 'dashboard';
    ?>
    <div class="wrap ap-wrap">
        <h1><?php esc_html_e( 'Vanguard Admin Protection', 'vanguard-admin-protection' ); ?></h1>
        <h2 class="nav-tab-wrapper">
            <a href="?page=vanguard-admin-protection&tab=dashboard" class="nav-tab <?php echo ( $current_tab == 'dashboard' ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Dashboard', 'vanguard-admin-protection' ); ?></a>
            <a href="?page=vanguard-admin-protection&tab=settings" class="nav-tab <?php echo ( $current_tab == 'settings' ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Settings', 'vanguard-admin-protection' ); ?></a>
            <a href="?page=vanguard-admin-protection&tab=authorize" class="nav-tab <?php echo ( $current_tab == 'authorize' ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Authorize Admins', 'vanguard-admin-protection' ); ?></a>
        </h2>

        <div class="ap-tab-content">
            <?php
            switch ( $current_tab ) {
                case 'settings':
                    vanguard_ap_settings_content();
                    break;
                case 'authorize':
                    vanguard_ap_authorize_admins_content();
                    break;
                case 'dashboard':
                default:
                    vanguard_ap_dashboard_content();
                    break;
            }
            ?>
        </div>
        
        <div style="margin-top: 40px; padding: 20px; border-top: 1px solid #c3c4c7; font-size: 11px; color: #646970; text-align: center;">
            <p><?php esc_html_e( 'WordPress® is a registered trademark of the WordPress Foundation. This plugin is an independent software and is not affiliated with or endorsed by the WordPress Foundation.', 'vanguard-admin-protection' ); ?></p>
        </div>
    </div>
    <?php
}

// Dashboard Content
function vanguard_ap_dashboard_content() {
    $stats = vanguard_ap_get_security_stats();
    
    $last_scan = get_option( 'vanguard_ap_last_scan_time', false );
    if ( $last_scan ) {
        if ( is_numeric( $last_scan ) ) {
            $timestamp = intval( $last_scan );
        } else {
            $utc_string = get_gmt_from_date( $last_scan );
            $timestamp = strtotime( $utc_string . ' UTC' );
        }
        $last_scan_display = wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp );
    } else {
        $last_scan_display = __( 'Pending', 'vanguard-admin-protection' );
    }
    ?>
    <p><?php esc_html_e( 'General overview of your WordPress installation\'s security status.', 'vanguard-admin-protection' ); ?></p>
    
    <div class="ap-cards">
        <div class="ap-card">
            <h3>
                <?php esc_html_e( 'Last System Scan', 'vanguard-admin-protection' ); ?>
                <span class="dashicons dashicons-backup" title="<?php esc_attr_e( 'The exact time the last automated security scan was executed.', 'vanguard-admin-protection' ); ?>"></span>
            </h3>
            <div class="ap-stat" style="font-size: 18px; margin-top: 15px; font-weight: 600; color: #3c434a;">
                <?php echo esc_html( $last_scan_display ); ?>
            </div>
        </div>
        <div class="ap-card">
            <h3>
                <?php esc_html_e( 'Total Events', 'vanguard-admin-protection' ); ?> 
                <span class="dashicons dashicons-info" title="<?php esc_attr_e( 'The total number of security events recorded by the plugin.', 'vanguard-admin-protection' ); ?>"></span>
            </h3>
            <div class="ap-stat"><?php echo esc_html( $stats['total_events'] ); ?></div>
        </div>
        <div class="ap-card ap-warning">
            <h3>
                <?php esc_html_e( 'Unauthorized Attempts', 'vanguard-admin-protection' ); ?>
                <span class="dashicons dashicons-info" title="<?php esc_attr_e( 'Attempts to create or promote users to privileged roles by unauthorized users or WP-CLI.', 'vanguard-admin-protection' ); ?>"></span>
            </h3>
            <div class="ap-stat"><?php echo esc_html( $stats['unauthorized_attempts'] ); ?></div>
        </div>
        <div class="ap-card ap-danger">
            <h3>
                <?php esc_html_e( 'Blocked Promotions', 'vanguard-admin-protection' ); ?>
                <span class="dashicons dashicons-info" title="<?php esc_attr_e( 'Attempts to promote users to administrators that were blocked or put under review.', 'vanguard-admin-protection' ); ?>"></span>
            </h3>
            <div class="ap-stat"><?php echo esc_html( $stats['promotion_attempts'] + $stats['blocked_admins'] ); ?></div>
        </div>
        <div class="ap-card ap-success">
            <h3>
                <?php esc_html_e( 'Ghost Admins Removed', 'vanguard-admin-protection' ); ?>
                <span class="dashicons dashicons-info" title="<?php esc_attr_e( 'Administrators detected in the database who were not authorized and were automatically degraded.', 'vanguard-admin-protection' ); ?>"></span>
            </h3>
            <div class="ap-stat"><?php echo esc_html( $stats['detected_admins'] ); ?></div>
        </div>
        <div class="ap-card ap-info">
            <h3>
                <?php esc_html_e( 'Rejected Promotions', 'vanguard-admin-protection' ); ?>
                <span class="dashicons dashicons-info" title="<?php esc_attr_e( 'Administrator promotion requests that were explicitly rejected.', 'vanguard-admin-protection' ); ?>"></span>
            </h3>
            <div class="ap-stat"><?php echo esc_html( $stats['rejected_promotions'] ); ?></div>
        </div>
    </div>

    <div class="ap-actions">
        <a href="?page=vanguard-admin-protection&tab=settings" class="button button-primary button-hero"><?php esc_html_e( 'Manage Administrators', 'vanguard-admin-protection' ); ?></a>
        <a href="?page=vanguard-admin-protection&tab=authorize" class="button button-secondary button-hero"><?php esc_html_e( 'Authorize New Admins', 'vanguard-admin-protection' ); ?></a>
        <a href="?page=vanguard-admin-protection-audit" class="button button-secondary button-hero"><?php esc_html_e( 'View Full Logs', 'vanguard-admin-protection' ); ?></a>
    </div>
    <?php
}

// Settings Page Content
function vanguard_ap_settings_content() {
    $primary_admin_id = absint( get_option( 'vanguard_ap_primary_admin_id', 0 ) );
    $current_user_id = get_current_user_id();

    // Process POST for Admin Roles
    if ( isset( $_POST['ap_save_settings'] ) && check_admin_referer( 'ap_settings_nonce', 'ap_nonce' ) ) {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $confirm_pass = isset( $_POST['ap_confirm_password'] ) ? (string) wp_unslash( $_POST['ap_confirm_password'] ) : '';
        if ( ! vanguard_ap_verify_current_user_password( $confirm_pass ) ) {
            vanguard_ap_log_audit( 'unauthorized_settings_password_failed', __( 'Failed password confirmation when attempting to modify administrator settings.', 'vanguard-admin-protection' ), $current_user_id );
            echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Error:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'Password confirmation failed. Administrator settings were not saved.', 'vanguard-admin-protection' ) . '</p></div>';
        } else {
        
        $new_authorized = array();
        $new_restricted = array();
        $removed_admins = array();
        
        $admin_statuses = isset( $_POST['admin_status'] ) ? array_map( 'sanitize_text_field', wp_unslash( (array) $_POST['admin_status'] ) ) : array();
        
        if ( ! empty( $admin_statuses ) ) {
            foreach ( $admin_statuses as $uid => $status ) {
                $uid = absint( $uid );
                if ( $uid === $primary_admin_id ) {
                    $new_authorized[] = $uid;
                    continue;
                }
                
                if ( $status === 'authorized' ) $new_authorized[] = $uid;
                elseif ( $status === 'restricted' ) $new_restricted[] = $uid;
                elseif ( $status === 'remove' ) $removed_admins[] = $uid;
            }
        }
        
        // Ensure Primary is ALWAYS there.
        if ( ! in_array( $primary_admin_id, $new_authorized ) ) {
            $new_authorized[] = $primary_admin_id;
        }

        if ( empty( $new_authorized ) ) {
            echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Error:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'You must keep at least 1 authorized administrator.', 'vanguard-admin-protection' ) . '</p></div>';
        } else {
            $new_authorized = array_unique( $new_authorized );
            $new_restricted = array_unique( $new_restricted );
            $block_uploads  = ! empty( $_POST['ap_block_restricted_uploads'] ) ? '1' : '0';
            
            vanguard_ap_run_internal( function() use ( $new_authorized, $new_restricted, $block_uploads ) {
                update_option( 'vanguard_ap_authorized_admins', $new_authorized );
                update_option( 'vanguard_ap_restricted_admins', $new_restricted );
                update_option( 'vanguard_ap_block_restricted_uploads', $block_uploads );
            } );
            
            vanguard_ap_log_audit( 'settings_updated', __( 'The list of protected administrators was updated.', 'vanguard-admin-protection' ), $current_user_id );
            
            // Degrade removed explicitly
            if ( ! empty( $removed_admins ) ) {
                vanguard_ap_run_internal( function() use ( $removed_admins, $primary_admin_id, $current_user_id ) {
                    foreach ( $removed_admins as $r_id ) {
                        if ( $r_id === $primary_admin_id ) continue;
                        $user_to_degrade = new WP_User( $r_id );
                        if ( $user_to_degrade->exists() && in_array( 'administrator', (array) $user_to_degrade->roles, true ) ) {
                            $user_to_degrade->set_role( 'subscriber' );

                            /* translators: %1$s: Removed administrator's ID, %2$s: User ID who performed the action */
                            $log_desc = __( 'Administrator ID %1$s was removed from the authorized list and degraded to subscriber by user ID %2$s.', 'vanguard-admin-protection' );
                            vanguard_ap_log_audit(
                                'admin_unauthorized_and_degraded',
                                sprintf( $log_desc, $r_id, $current_user_id ),
                                $current_user_id,
                                array( 'target_user' => $r_id )
                            );

                            $acting_admin = get_userdata($current_user_id);
                            /* translators: %1$s: User ID */
                            $acting_login = $acting_admin ? $acting_admin->user_login : sprintf( __( 'ID %1$s', 'vanguard-admin-protection' ), $current_user_id );

                            /* translators: %1$s: Username of degraded user, %2$s: ID, %3$s: Actor Username, %4$s: Actor ID */
                            $notif = __( 'User "%1$s" (ID: %2$s) has been removed from the protected lists and degraded to subscriber by "%3$s" (ID: %4$s).', 'vanguard-admin-protection' );
                            vanguard_ap_notify_admins(
                                __( 'Security Alert: Administrator Degraded', 'vanguard-admin-protection' ),
                                sprintf( $notif, $user_to_degrade->user_login, $r_id, $acting_login, $current_user_id )
                            );
                        }
                    }
                } );
            }
            
            echo '<div class="notice notice-success"><p>' . esc_html__( 'Settings saved successfully.', 'vanguard-admin-protection' ) . '</p></div>';
        }
        }
    }

    // Process POST for Scan Frequency
    if ( isset( $_POST['ap_save_scan_frequency'] ) && check_admin_referer( 'ap_scan_frequency_nonce', 'ap_nonce_scan_frequency' ) ) {
        $raw_frequency = isset( $_POST['scan_frequency'] ) ? sanitize_text_field( wp_unslash( $_POST['scan_frequency'] ) ) : 'six_hourly';
        $allowed_frequencies = array( 'thirty_minutes', 'hourly', 'three_hourly', 'six_hourly', 'twicedaily', 'daily', 'external' );
        $new_frequency = in_array( $raw_frequency, $allowed_frequencies, true ) ? $raw_frequency : 'six_hourly';
        $current_frequency = get_option( 'vanguard_ap_scan_frequency', 'six_hourly' );

        if ( $new_frequency !== $current_frequency ) {
            update_option( 'vanguard_ap_scan_frequency', $new_frequency );
            /* translators: %s: New scan frequency */
            vanguard_ap_log_audit( 'scan_frequency_updated', sprintf( __( 'Scan frequency updated to %s.', 'vanguard-admin-protection' ), $new_frequency ), get_current_user_id() );
            echo '<div class="notice notice-success"><p>' . esc_html__( 'Scan frequency updated successfully.', 'vanguard-admin-protection' ) . '</p></div>';

            vanguard_ap_clear_all_scheduled_events();
            if ( $new_frequency !== 'external' ) {
                if ( ! wp_next_scheduled( 'vanguard_ap_scheduled_scan' ) ) {
                    wp_schedule_event( time(), $new_frequency, 'vanguard_ap_scheduled_scan' );
                }
            }
        } else {
            echo '<div class="notice notice-info"><p>' . esc_html__( 'Scan frequency is already set to the selected value.', 'vanguard-admin-protection' ) . '</p></div>';
        }
    }

    // Process POST for Unlock Uninstall
    if ( isset( $_POST['ap_unlock_uninstall'] ) && check_admin_referer( 'ap_unlock_nonce', 'ap_nonce_unlock' ) ) {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $confirm_pass = isset( $_POST['ap_confirm_password'] ) ? (string) wp_unslash( $_POST['ap_confirm_password'] ) : '';
        if ( ! vanguard_ap_verify_current_user_password( $confirm_pass ) ) {
            vanguard_ap_log_audit( 'unauthorized_unlock_password_failed', __( 'Failed password confirmation when attempting to unlock plugin uninstallation.', 'vanguard-admin-protection' ), get_current_user_id() );
            echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Error:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'Password confirmation failed. Uninstallation protection remains active.', 'vanguard-admin-protection' ) . '</p></div>';
        } else {
            update_option( 'vanguard_ap_unlock_uninstall', time() + (15 * MINUTE_IN_SECONDS), false );
            vanguard_ap_log_audit( 'uninstallation_unlocked', __( 'The uninstallation protection has been temporarily unlocked for 15 minutes.', 'vanguard-admin-protection' ), get_current_user_id() );
            echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Warning:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'Uninstallation protection has been disabled for 15 minutes. You can now delete the plugin from the Plugins page.', 'vanguard-admin-protection' ) . '</p></div>';
        }
    }
    
    $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
    $restricted = get_option( 'vanguard_ap_restricted_admins', array() );
    $admins = get_users( array( 'role' => 'administrator' ) );
    $current_scan_frequency = get_option( 'vanguard_ap_scan_frequency', 'six_hourly' );
    
    // Generate secure URL for External Cron
    $secret_key = get_option( 'vanguard_ap_secret_key' );
    $cron_url = rest_url( 'vanguard-admin-protection/v1/scan?token=' . urlencode( $secret_key ) );
    ?>
    <h2><?php esc_html_e( 'Manage Administrators', 'vanguard-admin-protection' ); ?></h2>
    <div style="background: #fff; padding: 15px; border-left: 4px solid #00a0d2; margin-bottom: 20px; box-shadow: 0 1px 1px rgba(0,0,0,.04);">
        <p style="margin-top:0;"><strong><?php esc_html_e( 'Access Levels Explained:', 'vanguard-admin-protection' ); ?></strong></p>
        <ul style="list-style: disc; margin-left: 20px;">
            <li><strong><?php esc_html_e( 'Authorized (Full Privileges)', 'vanguard-admin-protection' ); ?>:</strong> <?php esc_html_e( 'Can create, promote, and delete other administrators.', 'vanguard-admin-protection' ); ?></li>
            <li><strong><?php esc_html_e( 'Restricted (Cannot manage admins)', 'vanguard-admin-protection' ); ?>:</strong> <?php esc_html_e( 'Keeps the Administrator role for all normal tasks (posts, plugins, themes), but is completely blocked from creating or editing other Administrators.', 'vanguard-admin-protection' ); ?></li>
            <li><strong><?php esc_html_e( 'Unauthorized (Degrade)', 'vanguard-admin-protection' ); ?>:</strong> <?php esc_html_e( 'Immediately strips the administrator role and converts them into a Subscriber.', 'vanguard-admin-protection' ); ?></li>
        </ul>
    </div>
    
    <form method="post" action="?page=vanguard-admin-protection&tab=settings">
        <?php wp_nonce_field( 'ap_settings_nonce', 'ap_nonce' ); ?>
        
        <table class="wp-list-table widefat fixed striped ap-table mt-4">
            <thead>
                <tr>
                    <th scope="col" style="width: 60px;"><?php esc_html_e( 'ID', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'User', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'Email', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'Access Level', 'vanguard-admin-protection' ); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ( $admins as $admin ) : 
                    $is_current = ( $admin->ID === get_current_user_id() );
                    $is_primary = ( $admin->ID === $primary_admin_id );
                    
                    $current_status = 'remove'; // default for any rogue admin found
                    if ( in_array( $admin->ID, $authorized ) ) $current_status = 'authorized';
                    elseif ( in_array( $admin->ID, $restricted ) ) $current_status = 'restricted';
                ?>
                <tr>
                    <td><?php echo esc_html( $admin->ID ); ?></td>
                    <td>
                        <strong><?php echo esc_html( $admin->user_login ); ?></strong>
                        <?php if ( $is_current ) echo ' <span style="color:green;">(' . esc_html__( 'You', 'vanguard-admin-protection' ) . ')</span>'; ?>
                        <?php if ( $is_primary ) echo ' <span style="color:red; font-weight:bold;">(' . esc_html__( 'Primary - Not Removable', 'vanguard-admin-protection' ) . ')</span>'; ?>
                    </td>
                    <td><?php echo esc_html( $admin->user_email ); ?></td>
                    <td>
                        <select name="admin_status[<?php echo esc_attr( $admin->ID ); ?>]" <?php echo $is_primary ? 'disabled' : ''; ?> style="width:100%; max-width:300px;">
                            <option value="authorized" <?php selected( $current_status, 'authorized' ); ?>><?php esc_html_e( 'Authorized (Full Privileges)', 'vanguard-admin-protection' ); ?></option>
                            <option value="restricted" <?php selected( $current_status, 'restricted' ); ?>><?php esc_html_e( 'Restricted (Cannot manage admins)', 'vanguard-admin-protection' ); ?></option>
                            <option value="remove" <?php selected( $current_status, 'remove' ); ?>><?php esc_html_e( 'Unauthorized (Degrade)', 'vanguard-admin-protection' ); ?></option>
                        </select>
                        <?php if ( $is_primary ) : ?>
                            <input type="hidden" name="admin_status[<?php echo esc_attr( $admin->ID ); ?>]" value="authorized">
                        <?php endif; ?>
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        
        <p style="margin-top: 15px;">
            <label for="ap_block_restricted_uploads">
                <input type="checkbox" name="ap_block_restricted_uploads" id="ap_block_restricted_uploads" value="1" <?php checked( get_option( 'vanguard_ap_block_restricted_uploads', '0' ), '1' ); ?>>
                <strong><?php esc_html_e( 'Block Restricted Administrators from uploading custom plugin/theme ZIP files', 'vanguard-admin-protection' ); ?></strong>
            </label>
        </p>

        <p style="margin-top: 15px;">
            <label for="ap_settings_confirm_password"><strong><?php esc_html_e( 'Confirm your current password to save administrator changes:', 'vanguard-admin-protection' ); ?></strong></label><br>
            <input type="password" name="ap_confirm_password" id="ap_settings_confirm_password" autocomplete="current-password" required class="regular-text" style="margin-top: 5px;">
        </p>

        <p class="submit">
            <input type="submit" name="ap_save_settings" class="button button-primary" value="<?php esc_attr_e( 'Save Settings', 'vanguard-admin-protection' ); ?>">
        </p>
    </form>

    <hr style="margin: 40px 0;">

    <h2><?php esc_html_e( 'Scan Frequency Settings', 'vanguard-admin-protection' ); ?></h2>
    <p><?php esc_html_e( 'Configure how often the plugin scans for unauthorized administrators and wp-config.php changes.', 'vanguard-admin-protection' ); ?></p>
    
    <form method="post" action="?page=vanguard-admin-protection&tab=settings">
        <?php wp_nonce_field( 'ap_scan_frequency_nonce', 'ap_nonce_scan_frequency' ); ?>
        <table class="form-table">
            <tr>
                <th scope="row"><?php esc_html_e( 'Select Scan Interval', 'vanguard-admin-protection' ); ?></th>
                <td>
                    <fieldset>
                        <legend class="screen-reader-text"><span><?php esc_html_e( 'Scan Interval', 'vanguard-admin-protection' ); ?></span></legend>
                        <label for="scan_frequency_30min">
                            <input type="radio" name="scan_frequency" id="scan_frequency_30min" value="thirty_minutes" <?php checked( $current_scan_frequency, 'thirty_minutes' ); ?> />
                            <?php esc_html_e( 'Every 30 Minutes', 'vanguard-admin-protection' ); ?>
                        </label><br>
                        <label for="scan_frequency_hourly">
                            <input type="radio" name="scan_frequency" id="scan_frequency_hourly" value="hourly" <?php checked( $current_scan_frequency, 'hourly' ); ?> />
                            <?php esc_html_e( 'Every Hour', 'vanguard-admin-protection' ); ?>
                        </label><br>
                        <label for="scan_frequency_3hr">
                            <input type="radio" name="scan_frequency" id="scan_frequency_3hr" value="three_hourly" <?php checked( $current_scan_frequency, 'three_hourly' ); ?> />
                            <?php esc_html_e( 'Every 3 Hours', 'vanguard-admin-protection' ); ?>
                        </label><br>
                        <label for="scan_frequency_6hr">
                            <input type="radio" name="scan_frequency" id="scan_frequency_6hr" value="six_hourly" <?php checked( $current_scan_frequency, 'six_hourly' ); ?> />
                            <?php esc_html_e( 'Every 6 Hours', 'vanguard-admin-protection' ); ?>
                        </label><br>
                        <label for="scan_frequency_12hr">
                            <input type="radio" name="scan_frequency" id="scan_frequency_12hr" value="twicedaily" <?php checked( $current_scan_frequency, 'twicedaily' ); ?> />
                            <?php esc_html_e( 'Every 12 Hours', 'vanguard-admin-protection' ); ?>
                        </label><br>
                        <label for="scan_frequency_24hr">
                            <input type="radio" name="scan_frequency" id="scan_frequency_24hr" value="daily" <?php checked( $current_scan_frequency, 'daily' ); ?> />
                            <?php esc_html_e( 'Every 24 Hours', 'vanguard-admin-protection' ); ?>
                        </label><br>
                        <label for="scan_frequency_external">
                            <input type="radio" name="scan_frequency" id="scan_frequency_external" value="external" <?php checked( $current_scan_frequency, 'external' ); ?> />
                            <strong><?php esc_html_e( 'External Server Cron (Custom)', 'vanguard-admin-protection' ); ?></strong>
                        </label>
                    </fieldset>
                </td>
            </tr>
        </table>
        <p class="submit">
            <input type="submit" name="ap_save_scan_frequency" class="button button-primary" value="<?php esc_attr_e( 'Save Scan Frequency', 'vanguard-admin-protection' ); ?>">
        </p>
    </form>
    
    <div style="background: #fff; border-left: 4px solid #2271b1; padding: 15px 20px; box-shadow: 0 1px 1px rgba(0,0,0,.04); margin-top: 30px;">
        <h3 style="margin-top: 0;"><?php esc_html_e( 'External Cron Setup (Advanced)', 'vanguard-admin-protection' ); ?></h3>
        <p><?php esc_html_e( 'If you selected "External Server Cron", you must configure a cron job on your hosting control panel (cPanel, Plesk, Forge, etc.) to trigger the scan at your desired interval (e.g., every 5 minutes). This is highly efficient and does not rely on website traffic.', 'vanguard-admin-protection' ); ?></p>
        
        <table class="form-table">
            <tr>
                <th scope="row"><?php esc_html_e( 'Secure Endpoint URL', 'vanguard-admin-protection' ); ?></th>
                <td>
                    <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                        <?php echo esc_url( $cron_url ); ?>
                    </code>
                    <p class="description"><?php esc_html_e( 'Keep this URL secret. It contains a unique token generated specifically for your site.', 'vanguard-admin-protection' ); ?></p>
                    <p class="description" style="margin-top: 6px; color: #b32d2e;">
                        <strong><?php esc_html_e( 'CDN / Proxy Cache Notice:', 'vanguard-admin-protection' ); ?></strong> 
                        <?php esc_html_e( 'If your site operates behind a CDN/WAF or reverse proxy, or when triggering this endpoint from external uptime monitors, always configure the monitor to use the HTTP POST method (or add a Cache Bypass rule for /wp-json/vanguard-admin-protection/*) to prevent GET responses from being cached.', 'vanguard-admin-protection' ); ?>
                    </p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Wget Command', 'vanguard-admin-protection' ); ?></th>
                <td>
                    <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                        wget -q -O - --user-agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)" --post-data="" '<?php echo esc_url( $cron_url ); ?>' &gt;/dev/null 2&gt;&amp;1
                    </code>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'cURL Command', 'vanguard-admin-protection' ); ?></th>
                <td>
                    <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                        curl -s -X POST -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" '<?php echo esc_url( $cron_url ); ?>' &gt;/dev/null 2&gt;&amp;1
                    </code>
                </td>
            </tr>
        </table>
    </div>

    <p>
        <button type="button" id="ap-toggle-troubleshooting" class="button button-secondary" style="margin-top: 15px;">
            <?php esc_html_e( 'Show Troubleshooting Guide', 'vanguard-admin-protection' ); ?>
        </button>
    </p>

    <div id="ap-troubleshooting-section" style="display: none; background: #fff; border-left: 4px solid #d63638; padding: 15px 20px; box-shadow: 0 1px 1px rgba(0,0,0,.04); margin-top: 15px;">
        <h3 style="margin-top: 0;"><?php esc_html_e( 'External Cron Troubleshooting', 'vanguard-admin-protection' ); ?></h3>
        <p><?php esc_html_e( 'If your external cron job is not triggering the scan, here are some common troubleshooting steps:', 'vanguard-admin-protection' ); ?></p>
        <ol style="list-style-type: decimal; margin-left: 20px;">
            <li style="margin-bottom: 10px;">
                <strong><?php esc_html_e( 'WAF / Cloudflare Blocking:', 'vanguard-admin-protection' ); ?></strong> 
                <?php esc_html_e( 'If your server is behind Cloudflare or a strict firewall (like ModSecurity), it might block default curl/wget requests. Use this command to simulate a real browser:', 'vanguard-admin-protection' ); ?>
                <table class="form-table" style="margin-top: 5px;">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'cURL (WAF/Cloudflare Bypass)', 'vanguard-admin-protection' ); ?></th>
                        <td>
                            <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                                curl -X POST -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" -s '<?php echo esc_url( $cron_url ); ?>' &gt;/dev/null 2&gt;&amp;1
                            </code>
                        </td>
                    </tr>
                </table>
            </li>
            <li><strong><?php esc_html_e( 'Verify Command Path:', 'vanguard-admin-protection' ); ?></strong> <?php esc_html_e( 'Sometimes, cron environments do not have the full PATH set. Try using the full path to `wget` or `curl` (e.g., `/usr/bin/wget` or `/usr/bin/curl`).', 'vanguard-admin-protection' ); ?></li>
            <li><strong><?php esc_html_e( 'Check SSL/TLS Issues:', 'vanguard-admin-protection' ); ?></strong> <?php esc_html_e( 'If your site uses HTTPS, your server\'s cron environment might have issues validating SSL certificates. For debugging, you can temporarily try these commands (use with caution, as `--no-check-certificate` and `-k` bypass SSL validation):', 'vanguard-admin-protection' ); ?>
                <table class="form-table" style="margin-top: 10px;">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Wget (SSL bypass)', 'vanguard-admin-protection' ); ?></th>
                        <td>
                            <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                                /usr/bin/wget --no-check-certificate -q -O - --user-agent="Mozilla/5.0" --post-data="" '<?php echo esc_url( $cron_url ); ?>' &gt;/dev/null 2&gt;&amp;1
                            </code>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'cURL (SSL bypass)', 'vanguard-admin-protection' ); ?></th>
                        <td>
                            <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                                /usr/bin/curl -k -s -X POST -A "Mozilla/5.0" '<?php echo esc_url( $cron_url ); ?>' &gt;/dev/null 2&gt;&amp;1
                            </code>
                        </td>
                    </tr>
                </table>
            </li>
            <li><strong><?php esc_html_e( 'Capture Output for Debugging:', 'vanguard-admin-protection' ); ?></strong> <?php esc_html_e( 'Temporarily remove `>/dev/null 2>&1` from your cron command to capture any error messages. For example:', 'vanguard-admin-protection' ); ?>
                <table class="form-table" style="margin-top: 10px;">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Wget (debug)', 'vanguard-admin-protection' ); ?></th>
                        <td>
                            <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                                /usr/bin/wget -q -O - --user-agent="Mozilla/5.0" --post-data="" '<?php echo esc_url( $cron_url ); ?>'
                            </code>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'cURL (debug)', 'vanguard-admin-protection' ); ?></th>
                        <td>
                            <code style="display:block; padding:10px; background:#f0f0f1; border:1px solid #c3c4c7; border-radius:3px; white-space: pre-wrap; word-break: break-all;">
                                /usr/bin/curl -s -X POST -A "Mozilla/5.0" '<?php echo esc_url( $cron_url ); ?>'
                            </code>
                        </td>
                    </tr>
                </table>
                <p class="description"><?php esc_html_e( 'Check your cron job\'s email output or log file for any messages.', 'vanguard-admin-protection' ); ?></p>
            </li>
            <li><strong><?php esc_html_e( 'Test Manually:', 'vanguard-admin-protection' ); ?></strong> <?php esc_html_e( 'Log into your server via SSH and try running the exact cron command manually to see the output directly.', 'vanguard-admin-protection' ); ?></li>
        </ol>
        <p class="description"><?php esc_html_e( 'Remember to revert any SSL bypass options and output redirection once debugging is complete for security and cleanliness.', 'vanguard-admin-protection' ); ?></p>
    </div>

    <hr style="margin: 40px 0;">

    <div style="background: #fff; border-left: 4px solid #d63638; padding: 15px 20px; box-shadow: 0 1px 1px rgba(0,0,0,.04); margin-top: 30px; margin-bottom: 20px;">
        <h3 style="margin-top: 0; color: #d63638;"><?php esc_html_e( 'Danger Zone', 'vanguard-admin-protection' ); ?></h3>
        <p><strong><?php esc_html_e( 'Uninstall / Delete Plugin', 'vanguard-admin-protection' ); ?></strong></p>
        <p><?php esc_html_e( 'By default, this plugin blocks its own deletion to prevent unauthorized users from removing your security. To uninstall the plugin from the WordPress interface, you must temporarily unlock it here.', 'vanguard-admin-protection' ); ?></p>
        <p><?php esc_html_e( 'Alternatively, you can always delete the plugin folder via FTP or your hosting control panel.', 'vanguard-admin-protection' ); ?></p>
        
        <?php 
        $unlock_time = get_option( 'vanguard_ap_unlock_uninstall' );
        $is_unlocked = ( $unlock_time && time() <= $unlock_time );
        if ( $is_unlocked ) : 
        ?>
            <div style="background: #fcf0f1; border: 1px solid #d63638; padding: 10px; color: #d63638; font-weight: bold; display: inline-block;">
                <span class="dashicons dashicons-unlock" style="vertical-align: middle;"></span> <?php esc_html_e( 'Uninstallation is currently UNLOCKED. You have less than 15 minutes to delete the plugin.', 'vanguard-admin-protection' ); ?>
            </div>
        <?php else : ?>
            <form method="post" action="?page=vanguard-admin-protection&tab=settings">
                <?php wp_nonce_field( 'ap_unlock_nonce', 'ap_nonce_unlock' ); ?>
                <p>
                    <label for="ap_unlock_confirm_password"><strong><?php esc_html_e( 'Confirm your current password to unlock uninstallation:', 'vanguard-admin-protection' ); ?></strong></label><br>
                    <input type="password" name="ap_confirm_password" id="ap_unlock_confirm_password" autocomplete="current-password" required class="regular-text" style="margin-top: 5px;">
                </p>
                <input type="submit" name="ap_unlock_uninstall" class="button button-danger" style="border-color: #d63638; color: #d63638;" value="<?php esc_attr_e( 'Temporary Unlock (15 Minutes)', 'vanguard-admin-protection' ); ?>" onclick="return confirm('<?php esc_attr_e( 'Are you sure you want to disable uninstallation protection for 15 minutes?', 'vanguard-admin-protection' ); ?>');">
            </form>
        <?php endif; ?>
    </div>
    <?php
}

// Admin Authorization Page Content
function vanguard_ap_authorize_admins_content() {
    $current_user_id = get_current_user_id();

    // Process POST actions for pending users
    if ( ( isset( $_POST['ap_authorize_full'] ) || isset( $_POST['ap_authorize_restricted'] ) || isset( $_POST['ap_reject_admins'] ) ) && check_admin_referer( 'ap_authorize_nonce', 'ap_nonce' ) ) {
        $requires_password = ( isset( $_POST['ap_authorize_full'] ) || isset( $_POST['ap_authorize_restricted'] ) );
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $confirm_pass = isset( $_POST['ap_confirm_password'] ) ? (string) wp_unslash( $_POST['ap_confirm_password'] ) : '';

        if ( $requires_password && ! vanguard_ap_verify_current_user_password( $confirm_pass ) ) {
            vanguard_ap_log_audit( 'unauthorized_auth_password_failed', __( 'Failed password confirmation when attempting to authorize a pending administrator.', 'vanguard-admin-protection' ), $current_user_id );
            echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Error:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'Password confirmation failed. No administrators were promoted.', 'vanguard-admin-protection' ) . '</p></div>';
        } else {
        
        $users_to_process = isset( $_POST['pending_users'] ) ? array_map( 'absint', wp_unslash( (array) $_POST['pending_users'] ) ) : array();
        
        if ( ! empty( $users_to_process ) ) {
            $authorized_admins = get_option( 'vanguard_ap_authorized_admins', array() );
            $restricted_admins = get_option( 'vanguard_ap_restricted_admins', array() );
            $pending_admins = get_option( 'vanguard_ap_pending_admins', array() );
            $count_processed = 0;

            foreach ( $users_to_process as $user_id ) {
                if ( in_array( $user_id, $pending_admins ) ) {
                    // Remove from pending
                    $pending_admins = array_diff( $pending_admins, array( $user_id ) );

                    $acting_admin_data = get_userdata($current_user_id);
                    /* translators: %1$s: User ID */
                    $acting_login = $acting_admin_data ? $acting_admin_data->user_login : sprintf( __( 'ID %1$s', 'vanguard-admin-protection' ), $current_user_id );
                    $target_user_data = get_userdata($user_id);
                    /* translators: %1$s: User ID */
                    $target_login = $target_user_data ? $target_user_data->user_login : sprintf( __( 'ID %1$s', 'vanguard-admin-protection' ), $user_id );

                    if ( isset( $_POST['ap_authorize_full'] ) ) {
                        $authorized_admins[] = $user_id;
                        $authorized_admins = array_unique( $authorized_admins );
                        
                        vanguard_ap_run_internal( function() use ( $user_id ) {
                            $user = new WP_User( $user_id );
                            $user->set_role( 'administrator' );
                        } );

                        /* translators: %1$s: Target ID, %2$s: Actor ID */
                        $log_desc = __( 'User ID %1$s authorized as FULL Administrator by user ID %2$s.', 'vanguard-admin-protection' );
                        vanguard_ap_log_audit( 'admin_authorized', sprintf( $log_desc, $user_id, $current_user_id ), $current_user_id, array( 'target_user' => $user_id ) );
                        
                        /* translators: %1$s: Target Username, %2$s: Target ID, %3$s: Actor Username, %4$s: Actor ID */
                        $notif = __( 'User "%1$s" (ID: %2$s) has been authorized as a FULL Administrator by "%3$s" (ID: %4$s).', 'vanguard-admin-protection' );
                        vanguard_ap_notify_admins( __( 'Vanguard Admin Protection: New Full Administrator', 'vanguard-admin-protection' ), sprintf( $notif, $target_login, $user_id, $acting_login, $current_user_id ) );
                        $count_processed++;
                        
                    } elseif ( isset( $_POST['ap_authorize_restricted'] ) ) {
                        $restricted_admins[] = $user_id;
                        $restricted_admins = array_unique( $restricted_admins );

                        vanguard_ap_run_internal( function() use ( $user_id ) {
                            $user = new WP_User( $user_id );
                            $user->set_role( 'administrator' );
                        } );

                        /* translators: %1$s: Target ID, %2$s: Actor ID */
                        $log_desc = __( 'User ID %1$s authorized as RESTRICTED Administrator by user ID %2$s.', 'vanguard-admin-protection' );
                        vanguard_ap_log_audit( 'admin_authorized', sprintf( $log_desc, $user_id, $current_user_id ), $current_user_id, array( 'target_user' => $user_id ) );
                        
                        /* translators: %1$s: Target Username, %2$s: Target ID, %3$s: Actor Username, %4$s: Actor ID */
                        $notif = __( 'User "%1$s" (ID: %2$s) has been authorized as a RESTRICTED Administrator by "%3$s" (ID: %4$s).', 'vanguard-admin-protection' );
                        vanguard_ap_notify_admins( __( 'Vanguard Admin Protection: New Restricted Administrator', 'vanguard-admin-protection' ), sprintf( $notif, $target_login, $user_id, $acting_login, $current_user_id ) );
                        $count_processed++;

                    } elseif ( isset( $_POST['ap_reject_admins'] ) ) {
                        $user = new WP_User( $user_id );
                        if ( $user->exists() ) {
                            vanguard_ap_run_internal( function() use ( $user ) {
                                $user->set_role( 'subscriber' );
                            } );
                        }

                        /* translators: %1$s: Target ID, %2$s: Actor ID */
                        $log_desc = __( 'User ID %1$s rejected as administrator by user ID %2$s.', 'vanguard-admin-protection' );
                        vanguard_ap_log_audit( 'admin_promotion_rejected', sprintf( $log_desc, $user_id, $current_user_id ), $current_user_id, array( 'target_user' => $user_id ) );
                        
                        /* translators: %1$s: Target Username, %2$s: Target ID, %3$s: Actor Username, %4$s: Actor ID */
                        $notif = __( 'The promotion of user "%1$s" (ID: %2$s) has been rejected by "%3$s" (ID: %4$s).', 'vanguard-admin-protection' );
                        vanguard_ap_notify_admins( __( 'Vanguard Admin Protection: Promotion Rejected', 'vanguard-admin-protection' ), sprintf( $notif, $target_login, $user_id, $acting_login, $current_user_id ) );
                        $count_processed++;
                    }
                }
            }
            vanguard_ap_run_internal( function() use ( $authorized_admins, $restricted_admins, $pending_admins ) {
                update_option( 'vanguard_ap_authorized_admins', $authorized_admins );
                update_option( 'vanguard_ap_restricted_admins', $restricted_admins );
                update_option( 'vanguard_ap_pending_admins', $pending_admins );
            } );

            /* translators: %1$s: Number of processed requests */
            $success_message_base = __( '%1$s request(s) processed successfully.', 'vanguard-admin-protection' );
            echo '<div class="notice notice-success"><p><strong>' . esc_html__( 'Success:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html( sprintf( $success_message_base, absint( $count_processed ) ) ) . '</p></div>';
        } else {
            echo '<div class="notice notice-warning"><p>' . esc_html__( 'No users selected.', 'vanguard-admin-protection' ) . '</p></div>';
        }
        }
    }

    $pending_admins_ids = get_option( 'vanguard_ap_pending_admins', array() );
    $pending_users = array();
    if ( ! empty( $pending_admins_ids ) ) {
        $pending_users = get_users( array( 'include' => $pending_admins_ids ) );
    }
    ?>
    <h2><?php esc_html_e( 'Authorize New Administrators', 'vanguard-admin-protection' ); ?></h2>
    <p><?php esc_html_e( 'Review and authorize users proposed for the administrator role. You can grant them Full Privileges or make them Restricted Administrators.', 'vanguard-admin-protection' ); ?></p>

    <?php if ( empty( $pending_users ) ) : ?>
        <div class="notice notice-info"><p><?php esc_html_e( 'No users pending authorization at this moment.', 'vanguard-admin-protection' ); ?></p></div>
    <?php else : ?>
        <form method="post" action="?page=vanguard-admin-protection&tab=authorize">
            <?php wp_nonce_field( 'ap_authorize_nonce', 'ap_nonce' ); ?>
            
            <table class="wp-list-table widefat fixed striped ap-table mt-4">
                <thead>
                    <tr>
                        <td class="manage-column column-cb check-column">
                            <input type="checkbox" id="ap-select-all-pending">
                        </td>
                        <th scope="col"><?php esc_html_e( 'ID', 'vanguard-admin-protection' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'User', 'vanguard-admin-protection' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Email', 'vanguard-admin-protection' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $pending_users as $user ) : ?>
                    <tr>
                        <th scope="row" class="check-column">
                            <input type="checkbox" name="pending_users[]" value="<?php echo esc_attr( $user->ID ); ?>">
                        </th>
                        <td><?php echo esc_html( $user->ID ); ?></td>
                        <td><strong><?php echo esc_html( $user->user_login ); ?></strong></td>
                        <td><?php echo esc_html( $user->user_email ); ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            
            <p style="margin-top: 15px;">
                <label for="ap_authorize_confirm_password"><strong><?php esc_html_e( 'Confirm your current password (required to promote administrators):', 'vanguard-admin-protection' ); ?></strong></label><br>
                <input type="password" name="ap_confirm_password" id="ap_authorize_confirm_password" autocomplete="current-password" class="regular-text" style="margin-top: 5px;">
            </p>

            <p class="submit" style="display: flex; gap: 10px; align-items: center;">
                <input type="submit" name="ap_authorize_full" class="button button-primary" value="<?php esc_attr_e( 'Promote to Full Admin', 'vanguard-admin-protection' ); ?>">
                <input type="submit" name="ap_authorize_restricted" class="button button-secondary" value="<?php esc_attr_e( 'Promote to Restricted Admin', 'vanguard-admin-protection' ); ?>">
                <input type="submit" name="ap_reject_admins" class="button button-danger" value="<?php esc_attr_e( 'Reject Selected', 'vanguard-admin-protection' ); ?>">
            </p>
        </form>
    <?php endif; ?>
    <?php
}

// Early handler for CSV Export before admin headers are sent
add_action( 'admin_init', 'vanguard_ap_handle_csv_export' );
function vanguard_ap_handle_csv_export() {
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '';
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $export = isset( $_GET['export'] ) ? sanitize_text_field( wp_unslash( $_GET['export'] ) ) : '';
    if ( 'vanguard-admin-protection-audit' === $page && 'csv' === $export ) {
        if ( ! current_user_can( 'manage_options' ) || ! vanguard_ap_is_current_user_authorized() ) {
            wp_die( esc_html__( 'You are not authorized to view or manage the Vanguard Admin Protection Audit Logs.', 'vanguard-admin-protection' ) );
        }
        check_admin_referer( 'ap_export_logs_nonce', 'ap_nonce_export' );
        vanguard_ap_export_audit_logs( 'csv' );
    }
}

// Audit Page (kept as a separate submenu)
function vanguard_ap_audit_page() {
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'vanguard-admin-protection' ) );
    }

    if ( ! vanguard_ap_is_current_user_authorized() ) {
        wp_die( esc_html__( 'You are not authorized to view or manage the Vanguard Admin Protection Audit Logs.', 'vanguard-admin-protection' ) );
    }
    
    // Process log deletion
    if ( isset( $_POST['ap_delete_audit_logs'] ) && check_admin_referer( 'ap_delete_logs_nonce', 'ap_nonce_delete_logs' ) ) {
        $deleted_count = vanguard_ap_delete_all_audit_logs();
        if ( $deleted_count !== false ) {
            echo '<div class="notice notice-success"><p><strong>' . esc_html__( 'Success:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'All audit logs have been deleted.', 'vanguard-admin-protection' ) . '</p></div>';
        } else {
            echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Error:', 'vanguard-admin-protection' ) . '</strong> ' . esc_html__( 'There was a problem trying to delete the audit logs.', 'vanguard-admin-protection' ) . '</p></div>';
        }
    }
    
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $filter = isset( $_GET['event_filter'] ) ? sanitize_text_field( wp_unslash( $_GET['event_filter'] ) ) : '';
    $logs = vanguard_ap_get_audit_logs( 50, 0, $filter );
    ?>
    <div class="wrap ap-wrap">
        <h1><?php esc_html_e( 'Security Audit Logs', 'vanguard-admin-protection' ); ?></h1>
        
        <div class="ap-audit-header">
            <form method="get">
                <input type="hidden" name="page" value="vanguard-admin-protection-audit">
                <select name="event_filter">
                    <option value=""><?php esc_html_e( 'All Events', 'vanguard-admin-protection' ); ?></option>
                    <option value="user_login" <?php selected($filter, 'user_login'); ?>><?php esc_html_e( 'Logins', 'vanguard-admin-protection' ); ?></option>
                    <option value="unauthorized_create_users_attempt" <?php selected($filter, 'unauthorized_create_users_attempt'); ?>><?php esc_html_e( 'Creation Attempts', 'vanguard-admin-protection' ); ?></option>
                    <option value="unauthorized_promote_users_attempt" <?php selected($filter, 'unauthorized_promote_users_attempt'); ?>><?php esc_html_e( 'Promotion Attempts', 'vanguard-admin-protection' ); ?></option>
                    <option value="admin_promotion_pending" <?php selected($filter, 'admin_promotion_pending'); ?>><?php esc_html_e( 'Pending Promotions', 'vanguard-admin-protection' ); ?></option>
                    <option value="admin_authorized" <?php selected($filter, 'admin_authorized'); ?>><?php esc_html_e( 'Authorized Admins', 'vanguard-admin-protection' ); ?></option>
                    <option value="unauthorized_admin_removed" <?php selected($filter, 'unauthorized_admin_removed'); ?>><?php esc_html_e( 'Removed Admins', 'vanguard-admin-protection' ); ?></option>
                    <option value="config_file_modified" <?php selected($filter, 'config_file_modified'); ?>><?php esc_html_e( 'Modified Files', 'vanguard-admin-protection' ); ?></option>
                    <option value="admin_unauthorized_and_degraded" <?php selected($filter, 'admin_unauthorized_and_degraded'); ?>><?php esc_html_e( 'Degraded Admins', 'vanguard-admin-protection' ); ?></option>
                    <option value="admin_promotion_rejected" <?php selected($filter, 'admin_promotion_rejected'); ?>><?php esc_html_e( 'Rejected Promotions', 'vanguard-admin-protection' ); ?></option>
                    <option value="audit_logs_deleted" <?php selected($filter, 'audit_logs_deleted'); ?>><?php esc_html_e( 'Deleted Logs', 'vanguard-admin-protection' ); ?></option>
                </select>
                <input type="submit" class="button" value="<?php esc_attr_e( 'Filter', 'vanguard-admin-protection' ); ?>">
            </form>
            
            <div class="ap-audit-actions">
                <a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=vanguard-admin-protection-audit&export=csv' ), 'ap_export_logs_nonce', 'ap_nonce_export' ) ); ?>" class="button button-secondary"><?php esc_html_e( 'Export to CSV', 'vanguard-admin-protection' ); ?></a>
                <form method="post" style="display:inline-block;">
                    <?php wp_nonce_field( 'ap_delete_logs_nonce', 'ap_nonce_delete_logs' ); ?>
                    <input type="submit" name="ap_delete_audit_logs" class="button button-danger" value="<?php esc_attr_e( 'Delete All Logs', 'vanguard-admin-protection' ); ?>" onclick="return confirm('<?php esc_attr_e( 'Are you sure you want to delete ALL audit logs? This action is irreversible.', 'vanguard-admin-protection' ); ?>');">
                </form>
            </div>
        </div>
        
        <table class="wp-list-table widefat fixed striped mt-4">
            <thead>
                <tr>
                    <th scope="col" style="width:60px;"><?php esc_html_e( 'ID', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col" style="width:200px;"><?php esc_html_e( 'Event Type', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col" style="width:80px;"><?php esc_html_e( 'User ID', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'Description', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col" style="width:120px;"><?php esc_html_e( 'IP', 'vanguard-admin-protection' ); ?></th>
                    <th scope="col" style="width:150px;"><?php esc_html_e( 'Date', 'vanguard-admin-protection' ); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php if ( empty( $logs ) ) : ?>
                <tr><td colspan="6"><?php esc_html_e( 'No audit logs available.', 'vanguard-admin-protection' ); ?></td></tr>
                <?php else : foreach ( $logs as $log ) : ?>
                <tr>
                    <td><?php echo esc_html( $log->id ); ?></td>
                    <td><span class="ap-badge ap-<?php echo esc_attr( str_replace('_', '-', $log->event_type) ); ?>"><?php echo esc_html( $log->event_type ); ?></span></td>
                    <td><?php echo esc_html( $log->user_id ); ?></td>
                    <td><?php echo esc_html( $log->description ); ?></td>
                    <td><code><?php echo esc_html( $log->ip_address ); ?></code></td>
                    <td><?php echo esc_html( $log->created_at ); ?></td>
                </tr>
                <?php endforeach; endif; ?>
            </tbody>
        </table>
    </div>
    <?php
}
