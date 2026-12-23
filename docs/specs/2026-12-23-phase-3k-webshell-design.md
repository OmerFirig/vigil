# Phase 3K: web shells

A break-in through a web application usually leaves a page that runs what its
caller sends. Lists of known web shells miss the next one, because a shell is
one line long and easily rewritten. Vigil looks at what the page does.

## What is done

`crates/vigil-cli/src/webshell.rs`, part of every scan (arrivals in web roots,
`vigil scan`, the scheduled scan, archives):

1. PHP is split into tokens; comments and text outside `<?php` go away.
2. Constant strings are put together and unpacked: `.`, `^`, `$w[3]`, `chr`,
   `strrev`, `str_rot13`, `base64_decode`, `gzinflate` and others. `eval` of
   such a string is read in its place, up to 50 layers. `$f = 'sys'.'tem';
   $f(…)` is then a call of `system`.
3. The request (`$_GET`, `$_POST`, cookies, `HTTP_` headers, `php://input`)
   and what comes over connections the page opens is followed through
   variables, array parts, properties, functions, constructors and callbacks.
4. A match is request data that reaches code (`eval`, `assert`, `/e`, a
   function whose name it chooses), a command (`system`, backticks,
   `proc_open` and its pipes), or both name and content of a file.
   `escapeshellarg`, a number, a comparison or any unknown function ends the
   trail.

Also: PHP inside pictures, JSP pages (commands, reflection, `defineClass`,
uploads), `.htaccess` and `.user.ini` that run pictures or a request as PHP,
and pages that run a long unreadable string that could not be unpacked
(medium).

A match only notifies (`web_shell`; alarm `malware_arrived` for new files).
Commands such a page runs are still met by `server_spawns_shell`.
`vigil signatures allow FILE` accepts one exact file.

## Limits

4 MiB of code, 64 MiB of string work and 60 million steps for one file; beyond
that it is given up. Shells that need `register_globals` (gone since PHP 5.4),
ASP, and pages that hide the name of the function in ways not listed above are
missed.

## Measured (2026-12-23, in a disposable VM)

- About 64,600 PHP files of 22 projects (WordPress, WooCommerce, Drupal, Joomla,
  Nextcloud, MediaWiki, phpMyAdmin, Symfony, Laravel, PrestaShop and
  others): 4 matches. Tiny File Manager and a script of OpenCart do run
  commands with data of the request; two were `.phar` files, which are now
  read only up to `__halt_compiler`, as PHP does.
- Three public collections of web shells: 478 of 701 `.php` files (68 %), 224
  of 257 JSP files (87 %). Of the 60 missed PHP files looked at, most need
  `register_globals`, are written in another language, or run nothing.
