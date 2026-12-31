<?php

namespace Centinela\Examples\Doctrine;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Query\QueryBuilder;
use Doctrine\ORM\EntityRepository;
use Doctrine\ORM\Query;

final class UserRepository extends EntityRepository
{
    public function find(string $x): void
    {
        $this->createQueryBuilder('u', $x); // error: sql
        $this->createQueryBuilder('u')
            ->from('User', $x) // error: sql
            ->set('u.name', ':name')
            ->set('u.name', $x) // error: sql
            ->add('where', $x) // error: sql
            ->setParameter('name', $x);
    }
}

function dbal(Connection $connection, QueryBuilder $builder, Query $query, UserRepository $users): void
{
    $x = $_GET['x'];
    $users->find($x);
    $query->setDQL('SELECT u FROM User u WHERE u.id = '.$x); // error: sql
    $connection->createSavepoint($x); // error: sql
    $connection->rollbackSavepoint('a');
    $connection->iterateAssociativeIndexed('SELECT '.$x); // error: sql

    $builder->update($x); // error: sql
    $builder->set('name', $builder->createNamedParameter($x));
    $builder->set('name', $x); // error: sql
    $builder->values(['name' => '?']);
    $builder->values(['name' => $x]); // error: sql
    $builder->with('a', 'SELECT '.$x); // error: sql
    $builder->leftJoin('u', 'post', 'p', 'p.id = '.$x); // error: sql
    $builder->leftJoin('u', 'post', 'p', 'p.id = '.(int) $x);
}
