#!/usr/bin/env perl
use strict;
use warnings;

# dzil build hook (dist.ini, [Run::AfterBuild]): put a capability check at
# the head of the Makefile.PL in the build directory given as the argument.
#
# File::SOPS types an integer as sops does, as an int64, and a perl whose IV
# is 4 bytes ($Config{ivsize} < 8) turns every integer wider than 32 bits into a
# double at parse time, so it would write a float where sops writes an int.
# "OS unsupported" with exit 0 is what CPAN Testers reads as NA instead of
# FAIL. The capability is what matters, not the system's name.

my $dir  = shift // die "usage: $0 BUILD_DIR\n";
my $file = "$dir/Makefile.PL";

open my $in, '<', $file or die "$file: $!\n";
my $text = do { local $/; <$in> };
close $in;

die "$file: already carries the int64 check\n" if $text =~ /\$Config::Config\{ivsize\}/;

my $check = <<'PERL';
BEGIN {
  require Config;
  if ($Config::Config{ivsize} < 8) {
    print 'OS unsupported: this perl has '.$Config::Config{ivsize}.'-byte integers, '
      ."File::SOPS needs 64-bit integers (an integer wider than 32 bits would be written\n"
      ."as a double, not as sops writes it)\n";
    exit 0;
  }
}

PERL

# After the generated-file comment, before the first statement.
$text =~ s/^(?=use strict;)/$check/m
  or die "$file: no 'use strict;' to put the check before\n";

open my $out, '>', $file or die "$file: $!\n";
print {$out} $text;
close $out or die "$file: $!\n";
