// Auto-refresh for the report table on dashboard.php.
// Loads the rows from log_rows.php using the same filters as the page.
var lastRowsHtml = null;

function reportrefresh() {
    fetch('log_rows.php' + window.location.search, { cache: 'no-store' })
        .then(function (r) {
            if (r.status === 403) {                 // session ended or not ADMIN1
                window.location.href = '../login.php';
                return null;
            }
            return r.ok ? r.text() : null;
        })
        .then(function (html) {
            if (html === null || html === lastRowsHtml) return;   // nothing new
            lastRowsHtml = html;
            document.getElementById('logTableBody').innerHTML = html;
        })
        .catch(function () {});
}