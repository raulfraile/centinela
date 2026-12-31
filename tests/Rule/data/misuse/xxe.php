<?php

namespace Centinela\Examples\Xxe;

function parse(string $xml, \DOMDocument $document): void
{
    simplexml_load_string($xml);
    simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT); // error: xxe
    simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOCDATA | LIBXML_NONET);
    $document->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD); // error: xxe, xxe
    $document->loadXML($xml, LIBXML_NONET);
    new \SimpleXMLElement($xml, LIBXML_DTDATTR); // error: xxe
}
