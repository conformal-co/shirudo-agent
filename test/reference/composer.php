<?php
// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Composer's order of two versions: composer/semver as Composer itself
// carries it, VersionParser::normalize and then Comparator. A string
// normalize refuses, and a branch (dev-main), which Composer does not
// order, is "invalid".
Phar::loadPhar(trim(shell_exec('command -v composer')), 'composer.phar');
require 'phar://composer.phar/vendor/autoload.php';
use Composer\Semver\Comparator;
use Composer\Semver\VersionParser;

echo '# composer/semver of Composer ', Composer\Composer::VERSION, " VersionParser, Comparator\n";
$parser = new VersionParser();
while (($line = fgets(STDIN)) !== false) {
    [$a, $b] = explode("\t", rtrim($line, "\n"));
    try {
        $x = $parser->normalize($a);
        $y = $parser->normalize($b);
    } catch (Throwable $e) {
        echo "invalid\n";
        continue;
    }
    if (str_starts_with($x, 'dev-') || str_starts_with($y, 'dev-')) {
        echo "invalid\n";
    } elseif (Comparator::lessThan($x, $y)) {
        echo "-1\n";
    } elseif (Comparator::greaterThan($x, $y)) {
        echo "1\n";
    } else {
        echo "0\n";
    }
}
