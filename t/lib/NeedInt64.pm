package NeedInt64;
use strict;
use warnings;
use Config;

# File::SOPS needs a perl with 64-bit integers and refuses to load without
# one (docs/adr/0075), so on a perl with a 4-byte IV there is nothing here to
# test: skip the file at compile time, before it loads anything.
sub import {
  return if $Config{ivsize} >= 8;
  print "1..0 # SKIP needs a perl with 64-bit integers (ivsize=$Config{ivsize})\n";
  exit 0;
}

1;
