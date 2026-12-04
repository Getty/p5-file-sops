#!/usr/bin/env perl
use strict;
use warnings;
use lib 't/lib';
use NeedInt64;
use PerlScript qw(perl_script);
use Test::More;
use Config;
use File::Spec;
use File::Temp qw( tempdir );

# ----------------------------------------------------------------------------
# On a perl whose IV is 4 bytes an integer wider than 32 bits is a double by the time
# a parser has returned it, and a double is a float to this distribution, so
# 9223372036854775807 would be written as 9223372036854776000 where sops
# writes the integer (docs/adr/0075). The distribution therefore refuses such
# a perl twice: Makefile.PL stops with "OS unsupported" and exit 0 (CPAN
# Testers grade NA), and loading the library there croaks.
#
# A real 4-byte-IV perl is not needed to pin either: both read
# $Config{ivsize}, and a child perl is told that it is 4. (The 32-bit run
# itself is the smoke's, bin/smoke --perl 32int.)
# ----------------------------------------------------------------------------

my $FAKE = <<'PERL';
BEGIN {
  open STDERR, '>&', \*STDOUT or die $!;
  require Config;
  my $orig = \&Config::FETCH;
  no warnings 'redefine';
  *Config::FETCH = sub { $_[1] eq 'ivsize' ? 4 : $orig->(@_) };
}
PERL

sub child {
  my ( $code, @arg ) = @_;
  open my $fh, '-|', $^X, '-Ilib', perl_script($FAKE.$code), @arg
    or die "cannot run $^X: $!";
  my $out = do { local $/; <$fh> };
  close $fh;
  return ( $out, $? >> 8 );
}

# The library.
my ( $out, $rc ) = child('require File::SOPS; print "loaded\n"; 1');
isnt $rc, 0, 'File::SOPS does not load on a perl with 4-byte integers';
unlike $out, qr/loaded/, '... and runs nothing after the refusal';

my ($err) = child('require File::SOPS::Encrypted');
like $err, qr/needs a perl with 64-bit integers.*ivsize 4/s,
  'the refusal names the cause';
unlike $err, qr/sops_age|AGE-SECRET-KEY/, '... and carries no key material';

# The Makefile.PL check.
my $dir = tempdir( CLEANUP => 1 );
my $mf  = File::Spec->catfile( $dir, 'Makefile.PL' );
open my $w, '>', $mf or die "$mf: $!";
print {$w} "# generated\nuse strict;\nuse warnings;\nprint \"PAST-THE-CHECK\\n\";\n";
close $w;

is system( $^X, 'maint/assert-int64-capability.pl', $dir ), 0,
  'the hook patches a Makefile.PL';
open my $r, '<', $mf or die "$mf: $!";
my $patched = do { local $/; <$r> };
close $r;
like $patched, qr/\$Config::Config\{ivsize\} < 8.*\nuse strict;/s,
  '... at the head, before the first statement';

( $out, $rc ) = child( 'do $ARGV[0]; 1', $mf );
is $rc, 0, 'with 4-byte integers the Makefile.PL exits 0 (NA, not FAIL)';
like $out, qr/^OS unsupported: this perl has 4-byte integers/m,
  '... saying "OS unsupported"';
unlike $out, qr/PAST-THE-CHECK/, '... before anything else of it runs';

my $real = qx{$^X $mf};
like $real, qr/PAST-THE-CHECK/, 'with 64-bit integers it carries on';
unlike $real, qr/OS unsupported/, '... without a refusal';

my $twice = qx{$^X maint/assert-int64-capability.pl $dir 2>&1};
isnt $?, 0, 'the hook refuses to patch the same file twice';
like $twice, qr/already carries the int64 check/, '... and says why';

done_testing;
