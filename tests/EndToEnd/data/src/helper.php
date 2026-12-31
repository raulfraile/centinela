<?php

// Without Laravel, e() is only what the project does
function e(string $text): string
{
    return trim($text);
}
echo e($_GET['name']);
