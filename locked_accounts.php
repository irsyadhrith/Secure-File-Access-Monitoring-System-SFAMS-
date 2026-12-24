<?php
// Locked accounts now live inside the dashboard (sidebar > Locked Accounts).
header("Location: dashboard.php?view=locked");
exit();