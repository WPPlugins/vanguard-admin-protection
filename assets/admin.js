document.addEventListener('DOMContentLoaded', function() {
    // Toggle troubleshooting section
    var toggleBtn = document.getElementById('ap-toggle-troubleshooting');
    var tsSection = document.getElementById('ap-troubleshooting-section');
    if (toggleBtn && tsSection) {
        toggleBtn.addEventListener('click', function(e) {
            e.preventDefault();
            if (tsSection.style.display === 'none') {
                tsSection.style.display = 'block';
                toggleBtn.textContent = vanguard_ap_admin_js_vars.hide_troubleshooting;
            } else {
                tsSection.style.display = 'none';
                toggleBtn.textContent = vanguard_ap_admin_js_vars.show_troubleshooting;
            }
        });
    }

    // Select all pending users checkbox
    var selectAllBtn = document.getElementById('ap-select-all-pending');
    if (selectAllBtn) {
        selectAllBtn.addEventListener('change', function(e) {
            var checkboxes = document.querySelectorAll('input[name="pending_users[]"]');
            checkboxes.forEach(function(cb) { cb.checked = e.target.checked; });
        });
    }
});
