<?php

namespace Centinela\Examples\Unserialize;

function read(string $data, array $options, bool $flag): void
{
    unserialize($data); // error: unserialize
    unserialize($data, ['max_depth' => 3]); // error: unserialize
    unserialize($data, ['allowed_classes' => true]); // error: unserialize
    unserialize($data, ['allowed_classes' => $flag]); // error: unserialize
    unserialize($data, ['allowed_classes' => false]);
    unserialize($data, ['allowed_classes' => [\DateTime::class]]);
    unserialize($data, $options);
    unserialize('a:0:{}');
    unserialize(serialize($options));
    unserialize(\serialize($data));
}
