<?php

$name = $_GET['name'];
echo $name; // error: html
$name = htmlspecialchars($name);
echo $name;
if (isset($_POST['q'])) {
    exec($_POST['q']); // error: shell
    exit;
}
echo $_COOKIE['x']; // error: html
exit(1);
