package PerlScript;
use strict;
use warnings;
use Exporter 'import';
use File::Temp qw( tempdir );

our @EXPORT_OK = qw( perl_script );

# A child perl is given a program FILE, never program text. On MSWin32 a
# list-form open/system/exec joins its arguments into one command line, and
# the C runtime cuts an argument at a quote or a newline, so `$^X -e $code`
# runs something other than $code and, for a code with a quote in it, exits 0.
# Tests that need a child run `$^X FILE ARGS` with the FILE from here.
my $dir;
my $serial = 0;

sub perl_script {
  my ($code) = @_;
  $dir ||= tempdir( CLEANUP => 1 );
  my $path = "$dir/child-" . ++$serial . '.pl';
  open my $fh, '>:raw', $path or die "$path: $!";
  print {$fh} $code;
  close $fh or die "$path: $!";
  return $path;
}

1;
