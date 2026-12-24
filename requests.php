<?php
// Access Requests now lives inside homepage.php (sidebar > Access Requests).
// This file only forwards old links / bookmarks to the new place.
header("Location: homepage.php?mode=requests");
exit();