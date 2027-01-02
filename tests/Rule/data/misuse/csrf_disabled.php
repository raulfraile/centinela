<?php

namespace Centinela\Examples\CsrfDisabled;

use Symfony\Component\Form\FormFactoryInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;

function forms(OptionsResolver $resolver, FormFactoryInterface $factory): void
{
    $resolver->setDefaults(['csrf_protection' => false]); // error: csrfDisabled
    $resolver->setDefaults(['csrf_protection' => false, 'method' => 'GET']);
    $factory->create('type', null, ['csrf_protection' => false, 'method' => 'get']);
    $resolver->setDefaults(['csrf_protection' => true]);
    $resolver->setDefault('csrf_protection', false); // error: csrfDisabled
    $resolver->setDefault('other', false);
    $factory->create('type', null, ['csrf_protection' => false]); // error: csrfDisabled
}
