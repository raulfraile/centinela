<?php

openssl_encrypt('text', 'aes-256-ecb', 'key');
exec('ls '.$_GET['directory']);
exit;
