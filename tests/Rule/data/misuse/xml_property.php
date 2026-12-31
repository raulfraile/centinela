<?php

namespace Centinela\Examples\XmlProperty;

function properties(\DOMDocument $document, \stdClass $other): void
{
    $document->substituteEntities = true; // error: xxe
    $document->resolveExternals = true; // error: xxe
    $document->resolveExternals = false;
    $document->formatOutput = true;
    $other->resolveExternals = true;
}
