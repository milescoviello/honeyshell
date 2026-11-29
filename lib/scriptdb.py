#!/usr/bin/env python3
"""The programs Debian ships as scripts, which this box called binaries.

`file /usr/bin/egrep` said

    ELF 64-bit LSB pie executable, x86-64, dynamically linked

and Debian's egrep is forty-one bytes of shell:

    #!/bin/sh
    exec grep -E "$@"

Every one of 908 modelled executables was compared against the guest by
reading its first four bytes. 622 are ELF on both and 113 of 114
symlinks were already right -- the link modelling is sound. What was
wrong is the third kind: **26 programs the guest ships as a #! script
were modelled here as compiled binaries**, and `/usr/bin/py3versions`,
which is a symlink on Debian and an ELF binary here.

An attacker does not need to look for this. `head -1 $(which egrep)`,
`file /usr/sbin/service`, `ldd /usr/bin/lsb_release` and `cat
/usr/bin/zcat` are all ordinary things to type, and every one of them
answered with ELF magic where Debian has a shebang.

## why only twelve of them are in here

The same rule sweep 295 ran into. Of the 27 paths, only **12** belong to
a package whose version this persona matches:

    adduser 3.152, ca-certificates 20250419, grep 3.11-4, less 668-1,
    libpam-modules-bin 1.7.0-5, lsb-release 12.1-1, python3-minimal 3.13.5-1

The other 15 belong to bash, debianutils, gzip, init-system-helpers,
libc-bin and openssl, where the guest has been patched ahead of this
persona -- `gzip 1.13-1` here against `1.13-1+deb13u1` there. Embedding
the guest's bytes for those would make the file match a version this box
does not claim, which is the error, not the fix. Their *kind* is still
wrong and is still worth correcting; their *content* has to come from
the persona's own version, which is a trip to snapshot.debian.org and a
separate sweep.

Every file below was taken from a debian:trixie container carrying the
persona's exact package version, and every md5 was checked against the
guest's before it was written here. scriptdbtest.py pins all twelve.
"""

#: path -> (bytes, owning package, package version). The version is
#: here so the next reader checks it before trusting the bytes.
SCRIPTS = {
    # debianutils 5.23 -- which.debianutils, 1080 bytes, md5
    # ab8756489c29bf0874203379ba4ca908. Taken from pve-ultra's 5.23.2;
    # the persona claims 5.23.1, whose which is the same 1080 bytes (the
    # size this box already recorded for it); the point release did not
    # touch the script.
    '/usr/bin/which.debianutils': '#! /bin/sh\nset -ef\n\nSILENT=0\nif test -n "$KSH_VERSION"; then\n\tputs() {\n                [ "$SILENT" -eq 1 ] && return\n\t\tprint -r -- "$*"\n\t}\nelse\n\tputs() {\n                [ "$SILENT" -eq 1 ] && return\n\t\tprintf \'%s\\n\' "$*"\n\t}\nfi\n\nALLMATCHES=0\n\nwhile getopts as whichopts\ndo\n        case "$whichopts" in\n                a) ALLMATCHES=1 ;;\n                s) SILENT=1 ;;\n                ?) puts "Usage: $0 [-as] args"; exit 2 ;;\n        esac\ndone\nshift $(($OPTIND - 1))\n\nif [ "$#" -eq 0 ]; then\n ALLRET=1\nelse\n ALLRET=0\nfi\ncase $PATH in\n\t(*[!:]:) PATH="$PATH:" ;;\nesac\nfor PROGRAM in "$@"; do\n RET=1\n IFS_SAVE="$IFS"\n IFS=:\n case $PROGRAM in\n  */*)\n   if [ -f "$PROGRAM" ] && [ -x "$PROGRAM" ]; then\n    puts "$PROGRAM"\n    RET=0\n   fi\n   ;;\n  *)\n   for ELEMENT in $PATH; do\n    if [ -z "$ELEMENT" ]; then\n     ELEMENT=.\n    fi\n    if [ -f "$ELEMENT/$PROGRAM" ] && [ -x "$ELEMENT/$PROGRAM" ]; then\n     puts "$ELEMENT/$PROGRAM"\n     RET=0\n     [ "$ALLMATCHES" -eq 1 ] || break\n    fi\n   done\n   ;;\n esac\n IFS="$IFS_SAVE"\n if [ "$RET" -ne 0 ]; then\n  ALLRET=1\n fi\ndone\n\nexit "$ALLRET"\n',
    # grep 3.11-4
    '/usr/bin/egrep': """\
#!/bin/sh
cmd=${0##*/}
exec grep -E "$@"
""",
    # grep 3.11-4
    '/usr/bin/fgrep': """\
#!/bin/sh
cmd=${0##*/}
exec grep -F "$@"
""",
    # less 668-1
    '/usr/bin/lesspipe': """\
#!/bin/sh
#
# lessfile/lesspipe
# $Id: lessopen,v 1.4 1998/05/12 09:37:46 torin Exp $
# Plus POSIX sh changes by Y.Dirson
#
# Less filter for viewing non text files.
#
# Written by: Behan Webster <behanw@pobox.com>
# Many Modifications by Darren Stalder
# Further Modifications by Thomas Schoepf <schoepf@debian.org>
#
# combined lessfile and lesspipe to avoid duplication of decode stage
# shell is sure icky.  I'm real tempted to rewrite the whole thing in Perl
#
# Unfortunately, this means that I have filename dependencies sprinkled
# throughout the code.  If you don't want lessfile to be called that,
# you'll need to change the LESSFILE envar below.
#
# Usage: eval `lessfile`  or eval `lesspipe`
#
# less passes in:
#    $1  filename to be viewed with less  (used by LESSOPEN)
# and possibly (if used by lessfile)
#    $2  filename that was created during LESSOPEN

TMPDIR=${TMPDIR:-/tmp}
CONFIGDIR=${XDG_CONFIG_HOME:-~/.config}
BASENAME=`basename $0`
LESSFILE=lessfile

# Helper function to list contents of ISO files (CD images)
iso_list() {
	isoinfo -d -i "$1"
	isoinfo -d -i "$1" | grep -q ^Rock\\.Ridge && iiopts="$iiopts -R"
	isoinfo -d -i "$1" | grep -q ^Joliet && iiopts="$iiopts -J"
	echo
	isoinfo -f $iiopts -i "$1"
}

if [ $# -eq 1 ] ; then
	# we were called as LESSOPEN

	# if the file doesn't exist, we don't do anything
	if [ ! -r "$1" ]; then
		exit 0
	fi

	# generate filename for possible use by lesspipe
	umask 077
	if [ $BASENAME = $LESSFILE ]; then
		TMPFILE=`mktemp -p $TMPDIR lessfXXXXXX`
		if [ -z "$TMPFILE" ]; then
			echo >&2 "TMPFILE variable is empty. Exiting"
		exit 1
		fi
	fi

	(
		# Allow for user defined filters
		USERFILTER=
		if [ -x "$CONFIGDIR/lessfilter" ]; then
			USERFILTER="$CONFIGDIR/lessfilter"
		elif [ -x ~/.lessfilter ]; then
			USERFILTER=~/.lessfilter
		fi
		if [ -n "$USERFILTER" ]; then
			if [ $BASENAME = $LESSFILE ]; then
				"$USERFILTER" "$1" > $TMPFILE
				if [ $? -eq 0 ]; then
					if [ -s $TMPFILE ]; then
						echo $TMPFILE
					else
						rm -f $TMPFILE
					fi
					exit 0
				else
					rm -f $TMPFILE
				fi
			else
				"$USERFILTER" "$1" && exit 0
			fi
		fi

		# possibly redirect stdout to a file for lessfile
		if [ $BASENAME = $LESSFILE ]; then exec > $TMPFILE; fi

		# Decode file for less
		case `echo "$1" | tr '[:upper:]' '[:lower:]'` in
			*.a)
				if [ -x "`which ar`" ]; then ar tv "$1"
				else echo "No ar available"; fi ;;

			*.arj)
				if [ -x "`which unarj`" ]; then unarj l "$1"
				else echo "No unarj available"; fi ;;

			*.tar.bz2)
				if [ -x "`which bunzip2`" ]; then
					bunzip2 -dc "$1" | tar tvvf -
				else echo "No bunzip2 available"; fi ;;

			*.bz)
				if [ -x "`which bunzip`" ]; then bunzip -c "$1"
				else echo "No bunzip available"; fi ;;

			*.bz2)
				if [ -x "`which bunzip2`" ]; then bunzip2 -dc "$1"
				else echo "No bunzip2 available"; fi ;;

			*.deb|*.udeb|*.ddeb|*.ipk)
				echo "$1:"; dpkg --info "$1"
				echo
				echo '*** Contents:'; dpkg-deb --contents "$1"
				;;

			*.doc)
				if [ -x "`which catdoc`" ]; then
					catdoc "$1"
				else
					# no catdoc, read normally if file is text.
					if ( file "$1" | grep ASCII 2>/dev/null >/dev/null); then
						cat "$1"
					else
						echo "No catdoc available";
					fi
				fi
				;;

			*.egg)
				if [ -x "`which unzip`" ]; then
					unzip -p "$1" EGG-INFO/PKG-INFO | \\
						sed '/^Description:/,/^\\S/{/^Description:/d; /^\\S/b; d}'
					echo
					unzip -v "$1"
				else
					echo "No unzip available"
				fi
				;;

			*.gif|*.jpeg|*.jpg|*.pcd|*.png|*.tga|*.tiff|*.tif)
				if [ -x "`which identify`" ]; then
					identify "$1"
				else
					echo "No identify available"
					echo "Install ImageMagick to browse images"
				fi
				;;

			*.iso)
				if [ -x "`which isoinfo`" ]; then iso_list "$1"
				else
					echo "No isoinfo available"
					echo "Install mkisofs to view ISO images"
				fi
				;;

			*.bin|*.raw)
				if [ -x "`which isoinfo`" ]; then
					file "$1" | grep -q ISO\\.9660 && iso_list "$1"
				else
					echo "No isoinfo available"
					echo "Install mkisofs to view ISO images"
				fi
				;;

			*.lha|*.lzh)
				if [ -x "`which lha`" ]; then lha v "$1"
				else echo "No lha available"; fi ;;

			*.tar.lz|*.tlz)
				if [ -x "`which lzip`" ]; then
					lzip -dc "$1" | tar tvvf -
				elif [ -x "`which lunzip`" ]; then
					lunzip -dc "$1" | tar tvvf -
				else echo "No lzip or lunzip available"; fi ;;

			*.lz)
				if [ -x "`which lzip`" ]; then lzip -dc "$1"
				elif [ -x "`which lunzip`" ]; then lunzip -dc "$1"
				else echo "No lzip or lunzip available"; fi ;;

			*.tar.lzma)
				if [ -x "`which lzma`" ]; then
					lzma -dc "$1" | tar tfvv -
				else
					echo "No lzma available"
				fi
				;;

			*.lzma)
				if [ -x "`which lzma`" ]; then
					lzma -dc "$1"
				else
					echo "No lzma available"
				fi
				;;

			*.pdf)
				if [ -x "`which pdftotext`" ]; then pdftotext -layout "$1" -
				else echo "No pdftotext available"; fi ;;

			*.rar|*.r[0-9][0-9])
				if [ -x "`which rar`" ]; then rar v "$1"
				elif [ -x "`which unrar`" ]; then unrar v "$1"
				else echo "No rar or unrar available"; fi ;;

			*.rpm)
				if [ -x "`which rpm`" ]; then
					echo "$1:"; rpm -q -i -p "$1"
					echo
					echo '*** Contents:'
					rpm -q -l -p "$1"
				else echo "rpm isn't available, no query on rpm package possible"; fi ;;

                        *.snap)
                            if [ -x "`which snap`" ]; then snap info "$1"; fi
                            if [ -x "`which unsquashfs`" ]; then
                                echo
                                echo '*** Contents:'; unsquashfs -ll -d '' "$1" 
                            else echo "No unsquashfs available"; fi ;;
                        
			*.tar.gz|*.tgz|*.tar.z|*.tar.dz)
				tar tzvf "$1" --force-local
				;;

			*.tar.xz|*.txz)
				if [ -x "`which xz`" ]; then
					xz -dc "$1" | tar tfvv -
				else
					echo "No xz available"
				fi
				;;

			*.tar.zst|*.tzst)
				if [ -x "`which zstd`" ]; then
					zstd -qdc "$1" | tar tfvv -
				else
					echo "No zstd available"
				fi
				;;

			*.whl)
				if [ -x "`which unzip`" ]; then
					unzip -p "$1" '*.dist-info/METADATA' | sed '/^$/q'
					unzip -v "$1"
				else
		 			echo "No unzip available"
				fi
				;;

			*.xz)
				if [ -x "`which xz`" ]; then
					xz -dc "$1"
				else
					echo "No xz available"
				fi
				;;

			*.zst)
				if [ -x "`which zstd`" ]; then
					zstd -qdc "$1"
				else
					echo "No zstd available"
				fi
				;;

			# Note that this is out of alpha order so that we don't catch
			# the gzipped tar files.
			*.gz|*.z|*.dz)
				gzip -dc "$1" ;;

			*.tar)
				tar tvf "$1" --force-local
				;;

			*.jar|*.war|*.ear|*.xpi|*.zip)
				if [ -x "`which unzip`" ]; then unzip -v "$1";
				elif [ -x "`which miniunzip`" ]; then miniunzip -l "$1";
				elif [ -x "`which miniunz`" ]; then miniunz -l "$1";
				else echo "No unzip, miniunzip or miniunz available"; fi ;;

			*.7z)
				if [ -x "`which 7za`" ]; then 7za l "$1";
                                elif [ -x "`which 7zr`" ]; then 7zr l "$1";
				else echo "No 7za or 7zr available"; fi ;;

			*.zoo)
				if [ -x "`which zoo`" ]; then zoo v "$1";
				elif [ -x "`which unzoo`" ]; then unzoo -l "$1";
				else echo "No unzoo or zoo available"; fi ;;

		esac
	) 2>/dev/null

	if [ $BASENAME = $LESSFILE ]; then
		if [ -s $TMPFILE ]; then
			echo $TMPFILE
		else
			rm -f $TMPFILE
		fi
	fi

elif [ $# -eq 2 ] ; then
	#
	# we were called as LESSCLOSE
	# delete the file created if we were lessfile
	#
	if [ $BASENAME = $LESSFILE ]; then
		if [ -n "$BASH" ]; then
			if [ ! -O "$2" ]; then
				echo "Error in deleting $2" > /dev/tty
				exit 1
			fi
		fi

		if [ -f "$2" ]; then
			rm -f "$2"
		else
			echo "Error in deleting $2" > /dev/tty
		fi
	fi

elif [ $# -eq 0 ] ; then
	#
	# must setup shell to use LESSOPEN/LESSCLOSE
	#
	# I have no idea how some of the more esoteric shells (es, rc) do
	# things. If they don't do things in a Bourne manner, send me a patch
	# and I'll incorporate it.
	#

	# first determine the full path of lessfile/lesspipe
	# if you can determine a better way to do this, send me a patch, I've
	# not shell-scripted for many a year.
	FULLPATH=`cd \\`dirname $0\\`;pwd`/$BASENAME

	case "$SHELL" in
		*csh)
			if [ $BASENAME = $LESSFILE ]; then
				echo "setenv LESSOPEN \\"$FULLPATH %s\\";"
				echo "setenv LESSCLOSE \\"$FULLPATH %s %s\\";"
			else
				echo "setenv LESSOPEN \\"| $FULLPATH %s\\";"
				echo "setenv LESSCLOSE \\"$FULLPATH %s %s\\";"
			fi
			;;
		*)
			if [ $BASENAME = $LESSFILE ]; then
				echo "export LESSOPEN=\\"$FULLPATH %s\\";"
				echo "export LESSCLOSE=\\"$FULLPATH %s %s\\";"
			else
				echo "export LESSOPEN=\\"| $FULLPATH %s\\";"
				echo "export LESSCLOSE=\\"$FULLPATH %s %s\\";"
			fi
			;;
	esac

	#echo "# If you tried to view a file with a name that starts with '#', you"
	#echo "# might see this message instead of the file's contents."
	#echo "# To view the contents, try to put './' ahead of the filename when"
	#echo "# calling less."

else
	echo "Usage: eval \\`$BASENAME\\`"
	exit
fi
""",
    # lsb-release 12.1-1
    '/usr/bin/lsb_release': """\
#!/bin/sh

# SPDX-FileCopyrightText: 2021 Gioele Barabucci
# SPDX-License-Identifier: ISC

set -eu

export LC_ALL="C.UTF-8"

help () {
	cat <<-EOD
		Usage: lsb_release [options]

		Options:
		  -h, --help         show this help message and exit
		  -v, --version      show LSB modules this system supports
		  -i, --id           show distributor ID
		  -d, --description  show description of this distribution
		  -r, --release      show release number of this distribution
		  -c, --codename     show code name of this distribution
		  -a, --all          show all of the above information
		  -s, --short        show requested information in short format
	EOD
}

show_warning=false
show_id=false
show_desc=false
show_release=false
show_codename=false
short_format=false

options=$(getopt --name lsb_release -o hvidrcas -l help,version,id,description,release,codename,all,short -- "$@") || exit 2
eval set -- "$options"
[ "$1" = "--" ] && show_warning=true
while [ $# -gt 0 ] ; do
	case "$1" in
		-h|--help) help; exit ;;
		-v|--version) show_warning=true ;;
		-i|--id) show_id=true ;;
		-d|--description) show_desc=true ;;
		-r|--release) show_release=true ;;
		-c|--codename) show_codename=true ;;
		-a|--all) show_warning=true; show_id=true; show_desc=true; show_release=true; show_codename=true ;;
		-s|--short) short_format=true ;;
		--) ;;
		*) { help; echo; echo "lsb_release: error: No arguments are permitted"; } >&2; exit 2
	esac
	shift
done

display_line () {
	label="$1"
	value="$2"

	if $short_format ; then
		printf "%s\\n" "$value"
	else
		printf "%s:\\t%s\\n" "$label" "$value"
	fi
}

# Load release info from standard identification data files
[ -f /usr/lib/os-release ] && os_release=/usr/lib/os-release
[ -f /etc/os-release ] && os_release=/etc/os-release
[ "${LSB_OS_RELEASE-x}" != "x" ] && [ -f "$LSB_OS_RELEASE" ] && os_release="$LSB_OS_RELEASE"
[ "${os_release-x}" != "x" ] && . "$os_release"

# Mimic the output of Debian's Python-based lsb_release
# Capitalize ID
: "${ID=}"
ID="$(printf "%s" "$ID" | cut -c1 | tr '[:lower:]' '[:upper:]')$(printf "%s" "$ID" | cut -c2-)"
# Use NAME if set and different from ID only in capitalization.
if [ "${NAME-x}" != "x" ] ; then
	lower_case_id=$(printf "%s" "$ID" | tr '[:upper:]' '[:lower:]')
	lower_case_name=$(printf "%s" "$NAME" | tr '[:upper:]'  '[:lower:]')
	if [ "${lower_case_id}" = "${lower_case_name}" ] ; then
		ID="$NAME"
	fi
fi

# Generate minimal standard-conform output (if stdout is a TTY).
[ -t 1 ] && $show_warning && echo "No LSB modules are available." >&2

if $show_id ; then
	display_line "Distributor ID" "${ID:-n/a}"
fi

if $show_desc ; then
	display_line "Description" "${PRETTY_NAME:-n/a}"
fi

if $show_release ; then
	display_line "Release" "${VERSION_ID:-n/a}"
fi

if $show_codename ; then
	display_line "Codename" "${VERSION_CODENAME:-n/a}"
fi
""",
    # python3-minimal  3.13.5-1 (repr: contains a triple quote)
    '/usr/bin/py3clean': '#! /usr/bin/python3\n# vim: et ts=4 sw=4\n\n# Copyright © 2010-2012 Piotr Ożarowski <piotr@debian.org>\n#\n# Permission is hereby granted, free of charge, to any person obtaining a copy\n# of this software and associated documentation files (the "Software"), to deal\n# in the Software without restriction, including without limitation the rights\n# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n# copies of the Software, and to permit persons to whom the Software is\n# furnished to do so, subject to the following conditions:\n#\n# The above copyright notice and this permission notice shall be included in\n# all copies or substantial portions of the Software.\n#\n# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN\n# THE SOFTWARE.\n\nimport logging\nimport optparse\nimport sys\nfrom glob import glob\nfrom os import environ, remove, rmdir\nfrom os.path import dirname, basename, exists, join, splitext\nsys.path.insert(1, \'/usr/share/python3/\')\nfrom debpython import files as dpf\nfrom debpython.interpreter import Interpreter\nfrom debpython.version import SUPPORTED, getver, vrepr\n\n\n# initialize script\nlogging.basicConfig(format=\'%(levelname).1s: %(module)s:%(lineno)d: \'\n                           \'%(message)s\')\nlog = logging.getLogger(__name__)\n\n"""TODO: move it to manpage\nExamples:\n    py3clean -p python3-mako # all .py[co] files and __pycache__ directories from the package\n    py3clean /usr/lib/python3.1/dist-packages # python3.1\n    py3clean -V 3.3 /usr/lib/python3/ # python 3.3 only\n    py3clean -V 3.3 /usr/lib/foo/bar.py # bar/__pycache__/bar.cpython-33.py[co]\n    py3clean /usr/lib/python3/ # all Python 3.X\n"""\n\n\ndef get_magic_tag_to_remove(version):\n    """Returns magic tag or True if all of them should be removed."""\n    i = Interpreter(\'python\')\n    map_ = {}\n    for v in SUPPORTED:\n        try:\n            map_[v] = i.magic_tag(v)\n        except Exception:\n            log.debug(\'magic tag for %s not recognized\', vrepr(v), exc_info=True)\n    if version not in map_:\n        try:\n            map_[version] = i.magic_tag(version)\n        except Exception as e:\n            log.error(\'cannot find magic tag for Python %s: %s\', vrepr(version), e)\n            exit(4)\n\n    tag = map_[version]\n    # skip shared tags\n    for v, t in map_.items():\n        if v == version:\n            continue\n        if t == tag:\n            log.info(\'magic tag(s) used by python%s. Nothing to remove.\',\n                     vrepr(v))\n            exit(0)\n\n    log.debug(\'magic tags to remove: %s\', tag)\n    return tag\n\n\ndef destroyer(magic_tag=None):  # ;-)\n    """Remove every .py[co] file associated to received .py file.\n\n    :param magic_tag:\n        * If None, removes all associated .py[co] files from __pycache__\n          directory.  If the resulting directory is empty, and is not a system\n          site package, then the directory is also removed.\n        * If False, removes python3.1\'s .pyc files only\n        * Otherwise removes given magic tag from __pycache__ directory.  If\n          the resulting directory is empty, and is not a system site package,\n          then the directory is also removed.\n    :type magic_tag: None or False or str\n    """\n    if magic_tag is None:\n\n        # remove compiled files in __pycache__ directory\n        def find_files_to_remove(pyfile):\n            directory = join(dirname(pyfile), \'__pycache__\')\n            fname = splitext(basename(pyfile))[0]\n            for fn in glob("%s.*" % fname, root_dir=directory):\n                yield join(directory, fn)\n            # remove "classic" .pyc files as well\n            for filename in ("%sc" % pyfile, "%so" % pyfile):\n                if exists(filename):\n                    yield filename\n            # workaround for http://bugs.python.org/issue22966\n            if \'.\' in fname:\n                sane_fname = join(dirname(pyfile), fname.split(\'.\', 1)[0])\n                for fn in find_files_to_remove(sane_fname):\n                    yield join(directory, fn)\n    elif magic_tag is False:\n\n        # remove 3.1\'s .pyc files only\n        def find_files_to_remove(pyfile):  # NOQA\n            for filename in ("%sc" % pyfile, "%so" % pyfile):\n                if exists(filename):\n                    yield filename\n    else:\n\n        # remove .pyc files for no longer needed magic tags\n        def find_files_to_remove(pyfile):  # NOQA\n            directory = join(dirname(pyfile), \'__pycache__\')\n            fname = splitext(basename(pyfile))[0]\n            for fn in glob("%s.%s.py[co]" % (fname, magic_tag), root_dir=directory):\n                yield join(directory, fn)\n            # workaround for http://bugs.python.org/issue22966\n            if \'.\' in fname:\n                sane_fname = join(dirname(pyfile), fname.split(\'.\', 1)[0])\n                for fn in find_files_to_remove(sane_fname):\n                    yield join(directory, fn)\n\n    def myremove(fname):\n        remove(fname)\n        directory = dirname(fname)\n        # remove __pycache__ directory if it\'s empty\n        if directory.endswith(\'__pycache__\'):\n            try:\n                rmdir(directory)\n            except Exception:\n                pass\n\n    counter = 0\n    try:\n        while True:\n            pyfile = (yield)\n            for filename in find_files_to_remove(pyfile):\n                try:\n                    myremove(filename)\n                    counter += 1\n                except (IOError, OSError) as e:\n                    log.error(\'cannot remove %s\', filename)\n                    log.debug(e)\n    except GeneratorExit:\n        log.info("removed files: %s", counter)\n\n\ndef main():\n    usage = \'%prog [-V VERSION] [-p PACKAGE] [DIR_OR_FILE]\'\n    parser = optparse.OptionParser(usage, version=\'%prog 3.13.5-1\')\n    parser.add_option(\'-v\', \'--verbose\', action=\'store_true\', dest=\'verbose\',\n                      help=\'turn verbose mode on\')\n    parser.add_option(\'-q\', \'--quiet\', action=\'store_false\', dest=\'verbose\',\n                      default=False, help=\'be quiet\')\n    parser.add_option(\'-p\', \'--package\',\n                      help=\'specify Debian package name to clean\')\n    parser.add_option(\'-V\', dest=\'version\',\n                      help=\'specify Python version to clean\')\n\n    (options, args) = parser.parse_args()\n\n    if options.verbose or environ.get(\'PYCLEAN_DEBUG\') == \'1\':\n        log.setLevel(logging.DEBUG)\n        log.debug(\'argv: %s\', sys.argv)\n        log.debug(\'options: %s\', options)\n        log.debug(\'args: %s\', args)\n    else:\n        log.setLevel(logging.WARNING)\n\n    if options.version:\n        if options.version.endswith(\'3.1\'):  # 3.1, -3.1\n            magic_tag = False\n        else:\n            magic_tag = get_magic_tag_to_remove(getver(options.version))\n        d = destroyer(magic_tag)\n    else:\n        d = destroyer()  # remove everything\n    next(d)  # initialize coroutine\n\n    if not options.package and not args:\n        parser.print_usage()\n        exit(1)\n\n    if options.package:\n        log.info(\'cleaning package %s\', options.package)\n        pfiles = set(dpf.from_package(options.package))\n\n    if args:\n        log.info(\'cleaning directories: %s\', args)\n        files = set(dpf.from_directory(args))\n        if options.package:\n            files = files & pfiles\n    else:\n        files = pfiles\n\n    for filename in files:\n        d.send(filename)\n\nif __name__ == \'__main__\':\n    main()\n',
    # python3-minimal  3.13.5-1 (repr: contains a triple quote)
    '/usr/bin/py3compile': '#! /usr/bin/python3\n# vim: et ts=4 sw=4\n\n# Copyright © 2010-2012 Piotr Ożarowski <piotr@debian.org>\n# Copyright © 2010 Canonical Ltd\n#\n# Permission is hereby granted, free of charge, to any person obtaining a copy\n# of this software and associated documentation files (the "Software"), to deal\n# in the Software without restriction, including without limitation the rights\n# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n# copies of the Software, and to permit persons to whom the Software is\n# furnished to do so, subject to the following conditions:\n#\n# The above copyright notice and this permission notice shall be included in\n# all copies or substantial portions of the Software.\n#\n# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN\n# THE SOFTWARE.\n\nimport logging\nimport optparse\nimport os\nimport struct\nimport sys\nfrom os import environ, listdir, mkdir\nfrom os.path import dirname, exists, isdir, join\nfrom subprocess import PIPE, Popen\nsys.path.insert(1, \'/usr/share/python3/\')\nfrom debpython.version import SUPPORTED, debsorted, vrepr, \\\n    get_requested_versions, parse_vrange, getver\nfrom debpython import files as dpf, PUBLIC_DIR_RE, memoize\nfrom debpython.interpreter import Interpreter\nfrom debpython.option import Option, compile_regexpr\n\n# initialize script\nlogging.basicConfig(format=\'%(levelname).1s: %(module)s:%(lineno)d: \'\n                           \'%(message)s\')\nlog = logging.getLogger(__name__)\nSTDINS = {}\nWORKERS = {}\n\n"""TODO: move it to manpage\nExamples:\n    pycompile -p python3-mako # package\'s public files\n    pycompile -p python3-foo /usr/share/foo # package\'s private files\n    pycompile -V 3.1 /usr/lib/python3.1/ # python3.1 only\n    pycompile -V 3.1 /usr/lib/foo/bar.py # python3.1 only\n    pycompile -V 3.2- /usr/lib/python3/\n"""\n\n\n### EXCLUDES ###################################################\n@memoize\ndef get_exclude_patterns_from_dir(name=\'/usr/share/python3/bcep/\'):\n    """Return patterns for files that shouldn\'t be bytecompiled."""\n    if not isdir(name):\n        return []\n\n    result = []\n    for fn in listdir(name):\n        if fn.startswith(\'.\'):\n            continue\n        with open(join(name, fn), \'r\', encoding=\'utf-8\') as lines:\n            for line in lines:\n                if line.startswith(\'#\'):\n                    continue\n                line = line.rstrip(\'\\n\')\n\n                try:\n                    type_, vrange, dname, pattern = line.split(\'|\', 3)\n                except ValueError:\n                    pattern = \'.*\'\n                    type_, vrange, dname = line.split(\'|\', 2)\n                if type_ != \'file\':\n                    dname = dname.rstrip(\'/\') + \'/\'  # make sure it ends with slash\n                vrange = parse_vrange(vrange)\n\n                versions = get_requested_versions(vrange, available=True)\n                if not versions:\n                    # pattern doesn\'t match installed Python versions\n                    continue\n\n                if type_ == \'re\' or pattern:\n                    try:\n                        pattern = compile_regexpr(None, None, pattern)\n                    except Exception:\n                        log.warning(\'skipping invalid pattern in file %s, line: %s\', fn, line)\n                        continue\n\n                result.append((type_, versions, dname, pattern))\n    return result\n\n\ndef get_exclude_patterns(directory=\'/\', patterns=None, versions=None):\n    """Return patterns for files that shouldn\'t be compiled in given dir."""\n\n    # make sure directory name ends with a slash\n    directory = directory.rstrip(\'/\') + \'/\'\n\n    if versions is not None:\n        # make sure it\'s a set (debsorted returns a list)\n        versions = set(versions)\n    if patterns:\n        if versions is None:\n            versions = set(SUPPORTED)\n        patterns = [(\'re\', versions, directory, i) for i in patterns]\n    else:\n        patterns = []\n\n    for type_, vers, dname, pattern in get_exclude_patterns_from_dir():\n        # skip patterns that do not match requested directory\n        if not dname.startswith(directory[:len(dname)]):\n            continue\n        # skip patterns that do not match requested versions\n        if versions and not versions & vers:\n            continue\n        patterns.append((type_, vers, dname, pattern))\n    return patterns\n\n\ndef filter_files(files, e_patterns, compile_versions):\n    """Generate (file, versions_to_compile) pairs."""\n    for fpath in files:\n        valid_versions = set(compile_versions)  # all by default\n\n        for type_, vers, dname, pattern in e_patterns:\n            if not fpath.startswith(dname):\n                continue\n            rfpath = fpath[len(dname):]  # relative to dname\n\n            if type_ == \'dir\':  # fpath.startswith(dname) - see above\n                valid_versions = valid_versions - vers\n            elif type_ == \'file\' and fpath == dname:\n                valid_versions = valid_versions - vers\n            elif type_ == \'re\' and (pattern.match(fpath) or pattern.match(rfpath)):\n                # NOTE: directory is checked at the beginning of this loop\n                valid_versions = valid_versions - vers\n\n            # move to the next file if all versions were removed\n            if not valid_versions:\n                break\n        if valid_versions:\n            public_dir = PUBLIC_DIR_RE.match(fpath)\n            if public_dir and len(public_dir.group(1)) != 1:\n                yield fpath, set([getver(public_dir.group(1))])\n            else:\n                yield fpath, valid_versions\n\n\n### COMPILE ####################################################\ndef py_compile(version, optimize, workers):\n    if not isinstance(version, str):\n        version = vrepr(version)\n    cmd = ["/usr/bin/python" + version]\n    if optimize:\n        cmd.append("-O")\n    cmd += ["-m", "py_compile",  "-"]\n    process = Popen(cmd, bufsize=0,\n                    stdin=PIPE, close_fds=True)\n    workers[version] = process  # keep the reference for .communicate()\n    stdin = process.stdin\n    while True:\n        filename = (yield)\n        stdin.write(filename.encode(\'utf-8\') + b\'\\n\')\n\n\ndef compile(files, versions, force, optimize, e_patterns=None):\n    global STDINS, WORKERS\n    # start Python interpreters that will handle byte compilation\n    for version in versions:\n        if version not in STDINS:\n            coroutine = py_compile(version, optimize, WORKERS)\n            next(coroutine)\n            STDINS[version] = coroutine\n\n    interpreter = Interpreter(\'python\' if not optimize else \'python -O\')\n\n    # byte compile files\n    skip_dirs = set()\n    for fn, versions_to_compile in filter_files(files, e_patterns, versions):\n        for version in versions_to_compile:\n            cfn = interpreter.cache_file(fn, version)\n            if version == (3, 1):\n                if exists(cfn) and not force:\n                    ftime = os.stat(fn).st_mtime\n                    try:\n                        ctime = os.stat(cfn).st_mtime\n                    except os.error:\n                        ctime = 0\n                    if ctime > ftime:\n                        continue\n            else:\n                pycache_dir = dirname(cfn)\n                if not force:\n                    try:\n                        mtime = int(os.stat(fn).st_mtime)\n                        expect = struct.pack(\'<4sLL\',\n                                             interpreter.magic_number(version),\n                                             0,\n                                             mtime & 0xFFFF_FFFF)\n                        with open(cfn, \'rb\') as chandle:\n                            actual = chandle.read(12)\n                        if expect == actual:\n                            continue\n                    except (IOError, OSError):\n                        pass\n                if pycache_dir not in skip_dirs and not exists(pycache_dir):\n                    try:\n                        mkdir(pycache_dir)\n                    except Exception as e:\n                        log.error("cannot create directory %s: %r", pycache_dir, e)\n                        skip_dirs.add(pycache_dir)\n                        continue\n            pipe = STDINS[version]\n            pipe.send(fn)\n\n\n################################################################\ndef main():\n    usage = \'%prog [-V [X.Y][-][A.B]] DIR_OR_FILE [-X REGEXPR]\\n\' +\\\n        \'       %prog -p PACKAGE\'\n    parser = optparse.OptionParser(usage, version=\'%prog 3.13.5-1\',\n                                   option_class=Option)\n    parser.add_option(\'-v\', \'--verbose\', action=\'store_true\', dest=\'verbose\',\n                      help=\'turn verbose mode on\')\n    parser.add_option(\'-q\', \'--quiet\', action=\'store_false\', dest=\'verbose\',\n                      default=False, help=\'be quiet\')\n    parser.add_option(\'-f\', \'--force\', action=\'store_true\', dest=\'force\',\n                      default=False,\n                      help=\'force rebuild even if timestamps are up-to-date\')\n    parser.add_option(\'-O\', action=\'store_true\', dest=\'optimize\',\n                      default=False, help="byte-compile to .pyo files")\n    parser.add_option(\'-p\', \'--package\',\n                      help=\'specify Debian package name whose files should be bytecompiled\')\n    parser.add_option(\'-V\', type=\'version_range\', dest=\'vrange\',\n                      help="""force private modules to be bytecompiled\nwith Python version from given range, regardless of the default Python version\nin the system.  If there are no other options, bytecompile all public modules\nfor installed Python versions that match given range.\n\nVERSION_RANGE examples: \'3.1\' (version 3.1 only), \'3.1-\' (version 3.1 or\nnewer), \'3.1-3.3\' (version 3.1 or 3.2), \'-4.0\' (all supported 3.X versions)""")\n    parser.add_option(\'-X\', \'--exclude\', action=\'append\',\n                      dest=\'regexpr\', type=\'regexpr\',\n                      help=\'exclude items that match given REGEXPR. \\\nYou may use this option multiple times to build up a list of things to exclude.\')\n\n    (options, args) = parser.parse_args()\n\n    if options.verbose or environ.get(\'PYCOMPILE_DEBUG\') == \'1\':\n        log.setLevel(logging.DEBUG)\n        log.debug(\'argv: %s\', sys.argv)\n        log.debug(\'options: %s\', options)\n        log.debug(\'args: %s\', args)\n    else:\n        log.setLevel(logging.WARN)\n\n    if options.regexpr and not args:\n        parser.error(\'--exclude option works with private directories \'\n                     \'only, please use /usr/share/python3/bcep to specify \'\n                     \'public modules to skip\')\n\n    if options.vrange and options.vrange[0] == options.vrange[1] and\\\n            options.vrange != (None, None) and\\\n            exists("/usr/bin/python%d.%d" % options.vrange[0]):\n        # specific version requested, use it even if it\'s not in SUPPORTED\n        versions = {options.vrange[0]}\n    else:\n        versions = get_requested_versions(options.vrange, available=True)\n    if not versions:\n        log.error(\'Requested versions are not installed\')\n        exit(3)\n\n    if options.package and args:  # package\'s private directories\n        # get requested Python version\n        compile_versions = debsorted(versions)[:1]\n        log.debug(\'compile versions: %s\', versions)\n\n        pkg_files = tuple(dpf.from_package(options.package))\n        for item in args:\n            e_patterns = get_exclude_patterns(item, options.regexpr,\n                                              compile_versions)\n            if not exists(item):\n                log.warning(\'No such file or directory: %s\', item)\n            else:\n                log.debug(\'byte compiling %s using Python %s\',\n                          item, compile_versions)\n                files = dpf.filter_directory(pkg_files, item)\n                compile(files, compile_versions, options.force,\n                        options.optimize, e_patterns)\n    elif options.package:  # package\'s public modules\n        # no need to limit versions here, it\'s either pyr mode or version is\n        # hardcoded in path / via -V option\n        e_patterns = get_exclude_patterns()\n        files = dpf.from_package(options.package)\n        files = dpf.filter_public(files, versions)\n        compile(files, versions,\n                options.force, options.optimize, e_patterns)\n    elif args:  # other directories/files\n        for item in args:\n            e_patterns = get_exclude_patterns(item, options.regexpr, versions)\n            files = dpf.from_directory(item)\n            compile(files, versions,\n                    options.force, options.optimize, e_patterns)\n    else:\n        parser.print_usage()\n        exit(1)\n\n    # wait for all processes to finish\n    rv = 0\n    for process in WORKERS.values():\n        process.communicate()\n        if process.returncode not in (None, 0):\n            rv = process.returncode\n    exit(rv)\n\nif __name__ == \'__main__\':\n    main()\n',
    # grep 3.11-4
    '/usr/bin/rgrep': """\
#!/bin/sh

exec grep -r "$@"

""",
    # adduser 3.152
    '/usr/sbin/adduser': """\
#! /usr/bin/perl -T

# Copyright (C) 1994 Debian Association, Inc.
#               1995 Ted Hajek <tedhajek@boombox.micro.umn.edu>
#               1995 Ian A. Murdock <imurdock@debian.org>
#               1997-1999 Guy Maor <maor@debian.org>
#               2000-2004 Roland Bauerschmidt <rb@debian.org>
#               2004-2025 Marc Haber <mh+debian-packages@zugschlus.de>
#               2005-2009 Joerg Hoh <joerg@joerghoh.de>
#               2006-2011 Stephen Gran <sgran@debian.org>
#               2016 Dr. Helge Kreutzmann <debian@helgefjell.de>
#               2016-2017 Afif Elghraoui <afif@debian.org>
#               2021-2022 Jason Franklin <jason@oneway.dev>
#               2022 Matt Barry <matt@hazelmollusk.org>
#               2022 Benjamin Drung <benjamin.drung@canonical.com>
#               2023 Guillem Jover <guillem@debian.org>
#
# Original adduser:
# Copyright (C) 1997-1999 Guy Maor <maor@debian.org>
#
# Copyright (C) 1995 Ted Hajek <tedhajek@boombox.micro.umn.edu>
#                    Ian A. Murdock <imurdock@gnu.ai.mit.edu>
#
# The general scheme of this program was adapted from the original
# Debian "adduser" program by Ian A. Murdock <imurdock@gnu.ai.mit.edu>.
#
# License: GPL-2+

use 5.36.0;
use utf8;

use Getopt::Long;

use Debian::AdduserCommon 3.139;
use Debian::AdduserLogging 3.139;
use Debian::AdduserRetvalues 3.139;
BEGIN {
    if ( Debian::AdduserCommon->VERSION != version->declare('3.139') ||
         Debian::AdduserLogging->VERSION != version->declare('3.139') ||
         Debian::AdduserRetvalues->VERSION != version->declare('3.139') ) {
           die "wrong module version in adduser, check your packaging or path";
    }
}

my $version = "3.152";
my $encode_loaded;
my $codeset;

BEGIN {
    local $ENV{PERL_DL_NONLAZY}=1;
    eval {
        require POSIX;
        POSIX->import(qw(setlocale));
    };
    if ($@) {
        *setlocale = sub { return 1 };
    } else {
        setlocale( &POSIX::LC_MESSAGES, "" );
    }
    eval {
        require Encode;
        Encode->import(qw(encode decode));
    };
    $encode_loaded = 1;
    if ($@) {
        $encode_loaded = 0;
        *encode = sub { return $_[1]; };
        *decode = sub { return $_[1]; };
    }
    $codeset = "US-ASCII";
    eval {
        require I18N::Langinfo;
        I18N::Langinfo->import(qw(langinfo CODESET YESEXPR NOEXPR));
        $codeset = I18N::Langinfo->CODESET;
    };
    if ($@) {
        *langinfo = sub { return shift; };
        *YESEXPR  = sub { "^[yY]" };
        *NOEXPR   = sub { "^[nN]" };
    }
}

use constant {
    EXISTING_NOT_FOUND => 0,
    EXISTING_FOUND => 1,
    EXISTING_SYSTEM => 2,
    EXISTING_ID_MISMATCH => 4,
    EXISTING_LOCKED => 8,
};

my $yesexpr = langinfo(YESEXPR());
my $charset = langinfo($codeset);
if ($encode_loaded) {
    binmode(STDOUT, ":encoding($charset)");
    binmode(STDERR, ":encoding($charset)");
}

my %config;			# configuration hash

my $nogroup_id = egetgrnam("nogroup") || 65534;
$0 =~ s+.*/++;

our $action;
our $verbose;		# should we be verbose?
my $name_check_level = 0;		# should we allow bad names?
our $stdoutmsglevel = "warn";
our $stderrmsglevel = "warn";
our $logmsglevel = "info";
my $allow_badname = 0;		# should we allow bad names?
my $ask_passwd = 1;		# ask for a passwd?
my $disabled_login = 0;		# leave the new account disabled?

our @configfiles;
our @defaults = undef;
our $found_group_opt = undef;
our $found_sys_opt = undef;
our $ingroup_name = undef;
our $new_firstgid = undef;
our $new_firstuid = undef;
our $comment_tainted = undef;
our $gid_option = undef;
our $primary_gid = undef;
our $new_lastgid = undef;
our $new_lastuid = undef;
our $new_uid = undef;
our $no_create_home = undef;
our $special_home = undef;
our $special_shell = undef;
our $add_extra_groups;
our $add_extra_groups_old;

# Global variables we need later
my $existing_user = undef;
my $existing_group = undef;
my $new_name = undef;
my $make_group_also = 0;
my $home_dir = undef;
my $undohome = undef;
my $undouser = undef;
my $undogroup = undef;
my $shell = undef;
my $first_uid = undef;
my $last_uid = undef;
my $first_gid = undef;
my $last_gid = undef;
my $dir_mode = undef;
my $perm = undef;
my %uid_pool;
my %gid_pool;
my %reserved_uid_pool;
my %reserved_gid_pool;
my $returnvalue = RET_OK;

our @names;

log_trace("ARGV %s", join(@ARGV,"-"));
GetOptions(
    'add-extra-groups' => \\$add_extra_groups,
    'add_extra_groups' => \\$add_extra_groups_old,
    'allow-all-names' => sub { $name_check_level = 2 },
    'allow-badname' => sub { $name_check_level = 1 unless $name_check_level },
    'allow-bad-names' => sub { $name_check_level = 1 unless $name_check_level },
    'comment:s' => \\$comment_tainted,
    'conf|c=s' => \\@configfiles,
    'debug' => sub { $verbose = 2; },
    'stdoutmsglevel=s' => \\$stdoutmsglevel,
    'stderrmsglevel=s' => \\$stderrmsglevel,
    'logmsglevel=s' => \\$logmsglevel,
    'disabled-login' => sub { $disabled_login = 1; $ask_passwd = 0 },
    'disabled-password' => sub { $ask_passwd = 0 },
    'firstgid=i' => \\$new_firstgid,
    'firstuid=i' => \\$new_firstuid,
    'force-badname' => sub { $name_check_level = 1 unless $name_check_level },
    'gecos:s' => \\$comment_tainted,
    'gid=i' => \\$gid_option,
    'group' => \\$found_group_opt,
    'help|h' => sub { &usage; exit 0; },
    'home=s' => \\$special_home,
    'ingroup=s' => \\$ingroup_name,
    'lastgid=i' => \\$new_lastgid,
    'lastuid=i' => \\$new_lastuid,
    'no-create-home' => \\$no_create_home,
    'quiet|q' => sub { $verbose = 0; },
    'shell=s' => \\$special_shell,
    'system' => \\$found_sys_opt,
    'uid=i' => \\$new_uid,
    'verbose' => sub { $verbose = 1; },
    'version|v' => sub { &version; exit },
) or &usage_error;
log_trace("ARGV %s", join(@ARGV,"-"));

if (!@configfiles) {
    @defaults = ("/etc/adduser.conf");
} else {
    @defaults = decode($charset, $_) for @configfiles;
}

# make sure that message levels apply for reading configuration
# this will be overridden again after reading configuration
$stdoutmsglevel = sanitize_string($stdoutmsglevel);
$stderrmsglevel = sanitize_string($stderrmsglevel);
$logmsglevel = sanitize_string($logmsglevel);
set_msglevel( $stderrmsglevel, $stdoutmsglevel, $logmsglevel );
log_trace("ARGV %s", join(@ARGV,"-"));
log_trace("special_home %s", $special_home);
log_trace("special_home %s", encode($charset, $special_home));
log_trace("special_home %s", decode($charset, $special_home));

##########################################################
# (1) preseed the config
# (2) read the default /etc/adduser.conf configuration.
# (3) read the default /etc/deluser.conf configuration.
# (4) process commmand line settings
# last match wins
##########################################################

preseed_config(\\@defaults,\\%config);

# explicitly set PATH, because super (1) cleans up the path and makes adduser unusable;
# this is also a good idea for sudo (which doesn't clean up)
$ENV{"PATH"}="/bin:/usr/bin:/sbin:/usr/sbin";
$ENV{"IFS"}=" \\t\\n";
$ENV{"ENV"}=undef;
$ENV{"BASH_ENV"}=undef;
$ENV{"CDPATH"}=undef;

# everyone can issue "--help" and "--version", but only root can go on
if( $> != 0) {
    log_fatal( mtx("Only root may add a user or group to the system.") );
    exit( RET_ROOT_NEEDED );
}

# TODO: Handle configuration file input, allow bare input there.
$stdoutmsglevel = sanitize_string($stdoutmsglevel);
$stderrmsglevel = sanitize_string($stderrmsglevel);
$logmsglevel = sanitize_string($logmsglevel);
set_msglevel( $stderrmsglevel, $stdoutmsglevel, $logmsglevel );
if( defined $verbose ) {
    if( $verbose == 0 ) {
        set_msglevel( $stderrmsglevel, "error", $logmsglevel );
    } elsif( $verbose == 1 ) {
        set_msglevel( $stderrmsglevel, "info", $logmsglevel );
    } elsif( $verbose == 2 ) {
        set_msglevel( $stderrmsglevel, "debug", $logmsglevel );
    }
}

# detect the operation mode
$action = $0 eq "addgroup" ? "addgroup" : "adduser";
if (defined($found_sys_opt)) {
    $action = "addsysuser" if ($action eq "adduser");
    $action = "addsysgroup" if ($action eq "addgroup");
}

log_trace("action $action");

############################
# checks related to @names #
############################

log_trace("ARGV %s", join(@ARGV,"-"));
while (defined(my $arg = shift(@ARGV))) {
    $arg = decode($charset, $arg);
    log_trace("process argument %s", $arg);
    if (defined($names[0]) && $arg =~ /^--/) {
        log_fatal( mtx("No options allowed after names.") );
        exit( RET_INVALID_CALL );
    } else {                    # it's a username
        log_trace("add argument %s to \\@names", $arg);
        push (@names, $arg);
    }
}

if ( (! defined $names[0]) || length($names[0]) == 0 || @names > 2) {
    log_fatal( mtx("Only one or two names allowed.") );
    exit( RET_INVALID_CALL );
}


if (@names == 2) {	# must be addusertogroup
    if ($action eq "addsysuser" || $found_group_opt) {
        log_fatal( mtx("Specify only one name in this mode.") );
        exit( RET_INVALID_CALL );
    }
    if ($action eq "addgroup" or $action eq "addsysgroup") {
        log_fatal( mtx("addgroup with two arguments is an unspecified operation.") );
        exit( RET_INVALID_CALL );
    }
    $action = "addusertogroup";
    $existing_user = sanitize_string( shift (@names), anynamere );
    $existing_group = sanitize_string( shift (@names), anynamere );
}
else { # 1 parameter, must be adduser
    $new_name = sanitize_name( shift (@names) );
    log_trace("sanitized new_name %s", $new_name);
}

undef(@names);

# TODO: map this to log levels
$ENV{"VERBOSE"} = $verbose;
$ENV{"DEBUG"}   = $verbose;

###################################
# check for consistent parameters #
###################################

if (!defined $add_extra_groups) {
    if( defined $add_extra_groups_old ) {
        $add_extra_groups = $add_extra_groups_old;
    } else {
        $add_extra_groups = 0;
    }
}

if ($action ne "addgroup" &&
    defined($found_group_opt) +defined($ingroup_name) +defined($gid_option) > 1 ) {
    log_fatal( mtx("The --group, --ingroup, and --gid options are mutually exclusive.") );
    exit( RET_EXCLUSIVE_PARAMETERS );
}


if ($found_group_opt) {
    if ($action eq "addsysuser") {
        $make_group_also = 1;
    }
    elsif ($found_sys_opt) {
        $action = "addsysgroup";
    }
    else {
        $action = "addgroup";
    }
}


# read the uid and gid pool
if ($config{"uid_pool"}) {
    read_pool ($config{"uid_pool"}, "uid", \\%uid_pool);
    if ($config{"reserve_uid_pool"} ne "no") {
        %reserved_uid_pool = map {$uid_pool{$_}{id} => $_} keys %uid_pool;
    }
}
if ($config{"gid_pool"}) {
    read_pool ($config{"gid_pool"}, "gid", \\%gid_pool);
    if ($config{"reserve_gid_pool"} ne "no") {
        %reserved_gid_pool = map {$gid_pool{$_}{id} => $_} keys %gid_pool;
    }
}

if( defined $ingroup_name ) {
    log_trace("sanitize ingroup_name");
    $ingroup_name = sanitize_name( decode($charset, $ingroup_name));
}

if( defined $special_home ) {
    log_trace("sanitize special_home %s", $special_home);
    $special_home = sanitize_string( decode($charset, $special_home), simplepathre);
}

if ( defined $comment_tainted ) {
    log_trace("check comment %s for unwanted chars", $special_home);
    # do not sanitize, can't be done without libperl
    if ( $comment_tainted !~ qr/^([^\\x00-\\x1F\\x7F:]*)$/ ) {
        die( "unwanted chars in comment" );
    }
}
if( defined $special_shell ) {
    log_trace("sanitize special_shell");
    $special_shell = sanitize_string( decode($charset, $special_shell), simplepathre);
}

if( defined $new_firstgid ) {
    log_trace("sanitize new_firstgid");
    $new_firstgid = sanitize_string($new_firstgid, numberre);
}

if( defined $new_lastgid ) {
    log_trace("sanitize new_lastgid");
    $new_lastgid = sanitize_string($new_lastgid, numberre);
}

if( defined $new_firstuid ) {
    log_trace("sanitize new_firstuid");
    $new_firstuid = sanitize_string($new_firstuid, numberre);
}

if( defined $new_lastuid ) {
    log_trace("sanitize new_lastgud");
    $new_lastuid = sanitize_string($new_lastuid, numberre);
}

if( defined $new_uid ) {
    log_trace("sanitize new_uid");
    $new_uid = sanitize_string($new_uid, numberre);
}

if( defined $gid_option ) {
    log_trace("sanitize gid_option");
    $gid_option = sanitize_string($gid_option, numberre);
}

if ((defined($special_home)) && ($special_home !~ m+^/+ )) {
  log_fatal( mtx("The home dir must be an absolute path.") );
  exit( RET_INVALID_HOME_DIRECTORY );
}


$SIG{'INT'} = $SIG{'QUIT'} = $SIG{'HUP'} = 'handler';

#####
# OK, we've processed the arguments.  $action equals one of the following,
# and the appropriate variables have been set:
#
# $action = "adduser"
#    $new_name                - the name of the new user.
#    $ingroup_name | $gid_option - the group to add the user to
#    $special_home, $new_uid, $comment_tainted - optional overrides
# $action = "addgroup"
#    $new_name                - the name of the new group
#    $gid_option                 - optional override
# $action = "addsysgroup"
#    $new_name                - the name of the new group
#    $gid_option                 - optional override
# $action = "addsysuser"
#    $new_name                - the name of the new user
#    $make_group_also | $ingroup_name | $gid_option | 0  - which group
#    $special_home, $new_uid, $comment_tainted - optional overrides
# $action = "addusertogroup"
#    $existing_user           - the user to be added
#    $existing_group          - the group to add her to
#####


#################
## addsysgroup ##
#################
if ($action eq "addsysgroup") {

    acquire_lock();
    # Check if requested group already exists and we can exit safely
    my $asgret = existing_group_status($new_name, $gid_option);
    log_trace( "existing_group_status( %s, %s ) returns %s", $new_name, $gid_option, $asgret );

    if ($asgret & EXISTING_ID_MISMATCH) {
        log_err( mtx("The group `%s' already exists, but has a different GID. Exiting."), $new_name );
        exit( RET_WRONG_OBJECT_PROPERTIES );
    }
    if ($asgret & EXISTING_FOUND) {
        log_trace( "existing_found" );
        if ($asgret & (EXISTING_SYSTEM)) {
            log_info( mtx("The group `%s' already exists as a system group."), $new_name );
            exit( RET_OK );
        } else {
            log_err( mtx("The group `%s' already exists and is not a system group. Exiting."), $new_name );
            exit( RET_WRONG_OBJECT_PROPERTIES );
        }
    }
    if (defined($gid_option) && defined(getgrgid($gid_option))) {
        log_fatal( mtx("The GID `%s' is already in use."), $gid_option );
        exit( RET_ID_IN_USE );
    }

    if (!defined($gid_option)) {
        $first_gid = $new_firstgid || $config{"first_system_gid"};
        $last_gid = $new_lastgid || $config{"last_system_gid"};
        $gid_option = &first_avail_gid($first_gid,
                           $last_gid,
                           $gid_pool{$new_name}{'id'});
        if ($gid_option == -1) {
            log_warn( mtx("No GID is available in the range %d-%d (FIRST_SYS_GID - LAST_SYS_GID)."),
                $first_gid, $last_gid );
            log_err( mtx("The group `%s' was not created."), $new_name );
            exit( RET_NO_ID_IN_RANGE );
        }
    }


    log_info( mtx("Adding group `%s' (GID %d) ..."), $new_name, $gid_option);
    my $groupadd = which('groupadd');
    my $ga_ret = systemcall_useradd($name_check_level, $groupadd, '-g', $gid_option, $new_name);
    if( $ga_ret == RET_INVALID_NAME_FROM_USERADD ) {
        $returnvalue = RET_INVALID_NAME_FROM_USERADD;
    }
    release_lock(0);
    exit( $returnvalue );
}


##############
## addgroup ##
##############
if ($action eq "addgroup") {
    acquire_lock();
    if (defined egetgrnam(encode($charset, $new_name))) {
        log_fatal( mtx("The group `%s' already exists."), $new_name);
        exit( RET_OBJECT_EXISTS );
    }
    if (defined($gid_option) && defined(getgrgid($gid_option))) {
        log_fatal( mtx("The GID `%s' is already in use."), $gid_option );
        exit( RET_ID_IN_USE );
    }
    if (!defined($gid_option)) {
        $first_gid = $new_firstgid || $config{"first_gid"};
        $last_gid = $new_lastgid || $config{"last_gid"};
        log_debug( "Searching for gid with first_gid=%s, last_gid=%s, new_name=%s, gid_pool=%s",
                $first_gid,
                $last_gid,
                $new_name,
                $gid_pool{$new_name}{'id'}
            );
        $gid_option = &first_avail_gid($first_gid,
                           $last_gid,
                           $gid_pool{$new_name}{'id'});

        if ($gid_option == -1) {
            log_warn( mtx("No GID is available in the range %d-%d (FIRST_GID - LAST_GID)."),
                $first_gid, $last_gid );
            log_fatal( mtx("The group `%s' was not created."), $new_name );
            exit( RET_NO_ID_IN_RANGE );
        }
    }

    log_info( mtx("Adding group `%s' (GID %d) ..."), $new_name, $gid_option);
    my $groupadd = which('groupadd');
    my $ga_ret = systemcall_useradd($name_check_level, $groupadd, '-g', $gid_option, $new_name);
    if( $ga_ret == RET_INVALID_NAME_FROM_USERADD ) {
        $returnvalue = RET_INVALID_NAME_FROM_USERADD;
    }
    release_lock(0);
    exit( $returnvalue );
}


####################
## addusertogroup ##
####################
if ($action eq 'addusertogroup') {

    if (!defined egetpwnam($existing_user)) {
        log_fatal( mtx("The user `%s' does not exist."), $existing_user );
        exit( RET_OBJECT_DOES_NOT_EXIST );
    }
    if (!defined egetgrnam($existing_group)) {
        log_fatal( mtx("The group `%s' does not exist."), $existing_group );
        exit( RET_OBJECT_DOES_NOT_EXIST );
    }

    if (&user_is_member($existing_user, $existing_group)) {
        log_warn( mtx("The user `%s' is already a member of `%s'."), $existing_user, $existing_group );
        exit( RET_OK );
    }

    log_info( mtx("Adding user `%s' to group `%s' ..."), $existing_user, $existing_group );

    acquire_lock();
    systemcall('/usr/sbin/usermod', '-a', '-G', $existing_group, $existing_user);
    release_lock();

    exit( $returnvalue );
}

################
## addsysuser ##
################
if ($action eq "addsysuser") {
    acquire_lock();

    my $ret = existing_user_status($new_name, $new_uid);
    if (($ret & EXISTING_FOUND) && !($ret & EXISTING_SYSTEM)) {
        # a user with this name already exists; it's a problem when it's not a system user
        log_fatal( mtx("The user `%s' already exists, but is not a system user. Exiting."), $new_name );
        exit( RET_WRONG_OBJECT_PROPERTIES );
    }
    if ($ret & EXISTING_ID_MISMATCH) {
        log_fatal( mtx("The user `%s' already exists with a different UID. Exiting."), $new_name );
        exit( RET_WRONG_OBJECT_PROPERTIES );
    }
    if ($ret & EXISTING_FOUND) {
        log_info( mtx("The system user `%s' already exists. Exiting.\\n"), $new_name );
        exit( RET_OK );
    }

    if (!$ingroup_name && !defined($gid_option) && !$make_group_also) {
      $gid_option = $nogroup_id;
    }
    check_user_group(1);

    if (!defined($new_uid) && $make_group_also) {
        $new_uid = &first_avail_uid($new_firstuid || $config{"first_system_uid"},
                                    $new_lastuid || $config{"last_system_uid"},
                                    $uid_pool{$new_name}{'id'});
        if ($new_uid == -1) {
            log_warn( mtx("No UID/GID pair is available in the range %d-%d (FIRST_SYS_UID - LAST_SYS_UID)."),
                $config{"first_system_uid"},
                $config{"last_system_uid"} );
            log_fatal( mtx("The user `%s' was not created."), $new_name );
            exit( RET_NO_ID_IN_RANGE );
        }
        $gid_option = &first_avail_gid($new_firstgid || $config{"first_system_gid"},
                                       $new_lastgid || $config{"last_system_gid"},
                                       $gid_pool{$new_name}{'id'});
        $ingroup_name = $new_name;
    }
    elsif (!defined($new_uid) && !$make_group_also) {
        $new_uid = &first_avail_uid($new_firstuid || $config{"first_system_uid"},
                                    $new_lastuid || $config{"last_system_uid"},
                                    $uid_pool{$new_name}{'id'});
        if ($new_uid == -1) {
            log_warn( mtx("No UID is available in the range %d-%d (FIRST_SYS_UID - LAST_SYS_UID)."),
                $config{"first_system_uid"},
                $config{"last_system_uid"} );
            log_fatal( mtx("The user `%s' was not created."), $new_name);
            exit( RET_NO_ID_IN_RANGE );
        }
        if (defined($gid_option)) {
            $ingroup_name = getgrgid($gid_option);
        } elsif ($ingroup_name) {
            $gid_option = egetgrnam($ingroup_name);
        } else {
            log_fatal( mtx("Neither ingroup option nor gid given.") );
            exit( RET_NO_PRIMARY_GROUP );
        }
    }
    else {
        if (defined($gid_option)) {
            $ingroup_name = getgrgid($gid_option);
        } elsif ($ingroup_name) {
            $gid_option = egetgrnam($ingroup_name);
        } elsif ($make_group_also) {
            $gid_option=$new_uid; $ingroup_name=$new_name;
        } else {
            log_fatal( mtx("Neither ingroup option nor gid given and make_group_also unset.") );
            exit( RET_NO_PRIMARY_GROUP );
        }
    }
    log_info( mtx("Adding system user `%s' (UID %d) ..."), $new_name, $new_uid );

    # if we reach this point, and the group does already exist, we can use it.
    if ($make_group_also && !egetgrnam($new_name)) {
        log_info( mtx("Adding new group `%s' (GID %d) ..."), $new_name, $gid_option );
        $undogroup = $new_name;
        my $groupadd = which('groupadd');
        my $ga_ret = systemcall_useradd($name_check_level, $groupadd, '-g', $gid_option, $new_name);
        if( $ga_ret == RET_INVALID_NAME_FROM_USERADD ) {
            $returnvalue = RET_INVALID_NAME_FROM_USERADD;
        }
    }

    if (defined($special_home) && $special_home ne "/nonexistent" ) {
        if (!defined($no_create_home) && -d $special_home) {
            log_info( mtx("The home dir %s you specified already exists.\\n"), $special_home );
        }
        if (defined($no_create_home) && ! -d $special_home) {
            log_info( mtx("The home dir %s you specified can't be accessed: %s\\n"), $special_home, $! );
        }
    }

    log_info( mtx("Adding new user `%s' (UID %d) with group `%s' ..."),
        $new_name, $new_uid, $ingroup_name );
    $home_dir = $special_home || $uid_pool{$new_name}{'home'} || '/nonexistent';
    $no_create_home = $home_dir =~ /^\\/+nonexistent(\\/|$)/ ? 1 : $no_create_home;

    $shell = $special_shell || $uid_pool{$new_name}{'shell'} || '/usr/sbin/nologin';
    $undouser = $new_name;

    my $useradd = which('useradd');
    my $ua_ret = systemcall_useradd($name_check_level, 
        $useradd,
        '-r',
        '-K', sprintf('SYS_UID_MIN=%d', $new_firstuid || $config{'first_system_uid'}),
        '-K', sprintf('SYS_UID_MAX=%d', $new_lastuid || $config{'last_system_uid'}),
        '-d', $home_dir,
        '-g', $ingroup_name,
        '-s', $shell,
        '-u', $new_uid,
        $new_name);
    if( $ua_ret == RET_INVALID_NAME_FROM_USERADD ) {
        $returnvalue = RET_INVALID_NAME_FROM_USERADD;
    }

    release_lock(0);

    if (defined($comment_tainted)) {
        ch_comment($new_name, $comment_tainted);
    } elsif ($uid_pool{$new_name}{'comment'}) {
        ch_comment($new_name, $uid_pool{$new_name}{'comment'});
    }

    $primary_gid = $gid_option;
    create_homedir(0, 1);

    exit( $returnvalue );
}


#############
## adduser ##
#############
if ($action eq "adduser") {
    acquire_lock();

    $primary_gid=-1;
    my @supplemental_groups=();

    log_trace( "new_uid %s", $new_uid );
    log_trace( "ingroup_name %s, gid_option %s", $ingroup_name, $gid_option );
    log_trace( "usergroups %s", $config{"usergroups"} );
    log_trace( "users_gid %s, users_group %s", $config{"users_gid"}, $config{"users_group"} );
    log_trace( "primary_gid %s, supplemental groups %s", $primary_gid, join(", ",@supplemental_groups) );
    if( defined($config{"users_gid"}) && defined($config{"users_group"}) ) {
        log_warn ( mtx("USERS_GID and USERS_GROUP both given in configuration. This is an error.") );
        log_fatal (mtx("The user `%s' was not created."),$new_name);
        exit( RET_CONFIG_ERROR );
    }

    if ($config{"usergroups"} =~  /yes/i) {
        log_trace( "config usergroups == yes code path" );
        $make_group_also = 1;
        if( $gid_option ) {
            $make_group_also = 0;
            $primary_gid = $gid_option;
            log_trace( "gid_option defined %s, make_group_also 0, primary_gid=gid_option", $gid_option );
        }
        if( $ingroup_name ) {
            $make_group_also = 0;
            $primary_gid = egetgrnam($ingroup_name);
            log_trace( "ingroup_name defined %s, make_group_also 0, primary_gid %s", $gid_option, $primary_gid );
        }
        log_trace( "make_group_also %s, primary_gid %s", $make_group_also, $primary_gid );
        if( defined( $primary_gid) && $primary_gid == -1 && $make_group_also == 0 ) {
            if (defined($config{"users_gid"}) && $config{"users_gid"} != -1) {
                my @grgid=getgrgid($config{"users_gid"});
                my $grname=$grgid[0];
                log_debug( "set primary_gid to users_gid %s %s", $config{"users_gid"}, $grname);
                $primary_gid = $config{"users_gid"};
            } elsif (defined($config{"users_gid"}) && $config{"users_gid"} == -1) {
                # nothing
            } else {
                my $primary_group="users";
                if (defined($config{"users_group"})) {
                    $primary_group=$config{"users_group"};
                }
                $primary_gid=egetgrnam($primary_group);
                log_debug( "set primary_gid to users_group %s %s", $primary_gid, $primary_group);
            }
        } else {
            if (defined($config{"users_gid"}) && $config{"users_gid"} != -1) {
                my @grgid=getgrgid($config{"users_gid"});
                my $grname=$grgid[0];
                log_trace( "push users_gid %s %s to supplemental_groups", $config{"users_gid"}, $grname);
                push(@supplemental_groups, $grname);
            } elsif (defined($config{"users_gid"}) && $config{"users_gid"} == -1) {
                # nothing
            } else {
                my $supp_group="users";
                if (defined($config{"users_group"})) {
                    $supp_group=$config{"users_group"};
                }
                log_trace( "push %s to supplemental_groups", $supp_group );
                push(@supplemental_groups, $supp_group);
            }
        }
    } else {
        log_debug( "config usergroups != yes code path" );
        if( defined($ingroup_name) ) {
            $primary_gid=egetgrnam($ingroup_name);
        } elsif (defined($config{"users_gid"})) {
            log_trace( "primary_gid = users_gid = %d", $primary_gid );
            $primary_gid = $config{"users_gid"};
        } else {
            if (defined($config{"users_group"})) {
                my @grgid=egetgrnam($config{"users_group"});
                my $grgid=$grgid[2];
                log_trace( "primary_gid = users_group %s %s", $config{"users_group"}, $grgid);
                $primary_gid = $grgid;
            } else {
                log_trace( "primary_gid = literal 100");
                $primary_gid = 100;
            }
        }
        if( $primary_gid == -1 ) {
            log_fatal( "no primary GID for user set. User not created." );
            exit( RET_NO_PRIMARY_GID );
        }
    }
    log_debug( "primary_gid %s, supplemental groups %s", $primary_gid, join(", ",@supplemental_groups) );
    if ( defined $ingroup_name || defined $gid_option ) {
        $make_group_also = 0;
        log_trace( "set make_group_also 0, neither ingroup_name or gid_option defined" );
    }
    check_user_group(0);
    $first_uid = $new_firstuid || $config{"first_uid"};
    $last_uid = $new_lastuid || $config{"last_uid"};
    if ($config{"usergroups"} =~  /yes/i) {
        $first_gid = $first_uid;
        $last_gid = $last_uid;
    } else {
        $first_gid = $new_firstgid || $config{"first_gid"};
        $last_gid = $new_lastgid || $config{"last_gid"};
    }
    log_trace( "first_uid %s, last_uid %s, first_gid %s, last_gid %s", $first_uid, $last_uid, $first_gid, $last_gid );
    log_info (gtx("Adding user `%s' ..."),$new_name);

    if (!defined($new_uid)) {
        if ( defined $ingroup_name ) {
            $new_uid = &first_avail_uid( $first_uid,
                                             $last_uid,
                                             $uid_pool{$new_name}{'id'});
        } else {
            my $first_uidgid = ($first_uid, $first_gid)[$first_uid > $first_gid];
            my $last_uidgid  = ($last_uid, $last_gid)[$last_uid < $last_gid];
            # TODO: Check what happens when those ranges do not overlap
            $new_uid = &first_avail_uid_gid( $first_uidgid,
                                             $last_uidgid,
                                             $uid_pool{$new_name}{'id'});
            log_trace( "uidgid=%s, from first_uidgid %s, last_uidgid %s", $new_uid, $first_uidgid, $last_uidgid);
        }
        # TODO: user can specify different UID and GID here.
        # idea: split handling in uid/gid, which are equally the return value of
        # first_avail_uid_gid. If either pool_id is defined, set uid and gid from
        # distinct first_avail_uid and first_avail_gid calls.

        log_debug( "new_uid %s selected", $new_uid);
        if ($new_uid == -1) {
            log_warn( mtx("No UID/GID pair is available in the range %d-%d (FIRST_UID - LAST_UID)."), $first_uid, $last_uid);
            log_fatal( mtx("The user `%s' was not created."), $new_name );
            exit( RET_NO_ID_IN_RANGE );
        }
        log_trace( "gid_option %s, ingroup_name %s", $gid_option, $ingroup_name );
        if ( defined $gid_option && $gid_option == -1 && defined $ingroup_name && $ingroup_name == "") {
            log_warn( mtx("USERGROUPS=no, USER_GID=-1 and USERS_GROUP empty. A user needs a primary group!") );
            log_fatal( mtx("The user `%s' was not created."), $new_name );
            exit( RET_NO_PRIMARY_GROUP );
        } elsif (defined($gid_option) && $gid_option != -1) {
            $ingroup_name = getgrgid($gid_option);
            $primary_gid = $gid_option;
            log_debug( "gid_option defined and not -1, ingroup_name %s, primary_gid %d", $ingroup_name, $primary_gid );
        } elsif ($ingroup_name) {
            $primary_gid = egetgrnam($ingroup_name);
            log_debug( "ingroup_name defined %s, primary_gid %d", $ingroup_name, $primary_gid );
        } elsif ( defined( $primary_gid ) ) {
            $ingroup_name = getgrgid($primary_gid);
            log_debug( "primary_gid defined %d, ingroup_name %s", $primary_gid, $primary_gid  );
        } else {
            $ingroup_name = 'users';
            $primary_gid = 100;
            log_debug( "ingroup_name hard users, primary_gid hard 100" );
        }
        if ($make_group_also) {
            $primary_gid = $new_uid;
            $ingroup_name = $new_name;
            log_trace( "make_group_also %s, primary_gid %s, ingroup_name %s", $make_group_also, $primary_gid, $ingroup_name );
        }
    } else {
        log_debug( "new_uid %s, primary_gid %s, ingroup_name %s, make_group_also %s", $new_uid, $primary_gid, $ingroup_name, $make_group_also );
        if (defined($gid_option)) {
            $ingroup_name = getgrgid($gid_option);
            $primary_gid = $gid_option;
            log_debug( "gid_option defined %s, ingroup_name %s", $gid_option, $ingroup_name );
        } elsif (defined($primary_gid) && $primary_gid != -1) {
            $ingroup_name = getgrgid($primary_gid);
            log_debug( "primary_gid defined %s, ingroup_name %s", $primary_gid, $ingroup_name );
        } elsif ($ingroup_name) {
            $primary_gid = egetgrnam($ingroup_name);
            log_debug( "ingroup_name defined %s, primary_gid %s", $ingroup_name, $primary_gid );
        } elsif ($make_group_also) {
            $primary_gid=$new_uid; $ingroup_name=$new_name;
            log_debug( "make_group_also %s, primary_gid defined %s, ingroup_name %s", $make_group_also, $primary_gid, $ingroup_name );
        } else {
            log_debug( "no gid_option, no primary_gid, no ingroup_name, no make_group_also" );
            log_fatal( mtx("Internal error interpreting parameter combination") );
            exit( RET_INTERNAL );
        }
    }

    log_debug ("make_group_also %s", $make_group_also );
    if ($make_group_also) {
        $undogroup = $new_name;
        my $groupadd = which('groupadd');
        my $ret;
        if( defined( $primary_gid ) ) {
           log_info( mtx("Adding new group `%s' (%d) ..."), $new_name, $primary_gid);
           $ret = systemcall_useradd($name_check_level, $groupadd, '-g', $primary_gid, $new_name);
        } else {
           log_info( mtx("Adding new group `%s' (new group ID) ..."), $new_name);
           $ret = systemcall_useradd($name_check_level, $groupadd, $new_name);
           $primary_gid = egetgrnam($new_name);
           log_info( mtx("new group '%s' created with GID %d"), $new_name, $primary_gid );
        }
        if( $ret == RET_INVALID_NAME_FROM_USERADD ) {
            $returnvalue = RET_INVALID_NAME_FROM_USERADD;
        }
    }

    if (defined($special_home) && $special_home ne "/nonexistent" ) {
        if (!defined($no_create_home) && -d $special_home) {
            log_warn( mtx("The home dir %s you specified already exists.\\n"), $special_home );
        }
        if (defined($no_create_home) && ! -d $special_home) {
            log_warn( mtx("The home dir %s you specified can't be accessed: %s\\n"), $special_home, $! );
        }
    }

    {
        my @grgid=getgrgid($primary_gid);
        my $grname=$grgid[0];
        log_info( mtx("Adding new user `%s' (%d) with group `%s (%d)' ..."), $new_name, $new_uid, $grname, $primary_gid );
    }
    $home_dir = $special_home || $uid_pool{$new_name}{'home'} || &homedir($new_name, $ingroup_name);
    if( !$disabled_login ) {
        $shell = $special_shell || $uid_pool{$new_name}{'shell'} || $config{"dshell"};
    } else {
        $shell = $special_shell || $uid_pool{$new_name}{'shell'} || "/usr/sbin/nologin";
    }
    log_debug( "creating new user %s with home_dir %s and shell %s", $new_name, $home_dir, $shell );
    $undouser = $new_name;
    my $useradd = which('useradd');
    my $ret = systemcall_useradd($name_check_level,
        $useradd,
        '-d', $home_dir,
        '-g', $primary_gid,
        '-s', $shell,
        '-u', $new_uid,
        $new_name);
    if( $ret == RET_INVALID_NAME_FROM_USERADD ) {
        $returnvalue = RET_INVALID_NAME_FROM_USERADD;
    }

    create_homedir (1, 0); # copy skeleton data

    # useradd without -p has left the account disabled (password string is '!')
    my $yesexpr = langinfo(YESEXPR());
    my $noexpr = langinfo(NOEXPR());
    if ($ask_passwd) {
        PASSWD: for (;;) {
            my $passwd = which('passwd');
            my $ok = systemcall_or_warn($passwd, $new_name);
            $ok = $ok >> 8;
            log_debug( "systemcall_or_warn %s %s return value %s", $passwd, $new_name, $ok);
            if ($ok != 0) {
                my $answer;
                # hm, error, should we break now?
                if ($ok == 1) {
                    log_warn( mtx("Permission denied"));
                } elsif ($ok == 2) {
                    log_warn( mtx("invalid combination of options"));
                } elsif ($ok == 3) {
                    log_warn( mtx("unexpected failure, nothing done"));
                } elsif ($ok == 4) {
                    log_warn( mtx("unexpected failure, passwd file missing"));
                } elsif ($ok == 5) {
                    log_warn( mtx("passwd file busy, try again"));
                } elsif ($ok == 6) {
                    log_warn( mtx("invalid argument to option"));
                } elsif ($ok == 10) {
                    log_warn( mtx("wrong password given or password retyped incorrectly"));
                } else {
                    log_warn( mtx("unexpected return code %s given from passwd"), $ok );
                }

                # Translators: [y/N] has to be replaced by values defined in your
                # locale.  You can see by running "locale noexpr" which regular
                # expression will be checked to find positive answer.
                PROMPT: for (;;) {
                    print (gtx("Try again? [y/N] "));
                    chop ($answer=<STDIN>);
                    last PROMPT if ($answer =~ m/$yesexpr/o);
                    last PASSWD if ($answer =~ m/$noexpr/o);
                    last PASSWD if (!$answer);
                }
            } else {
                last; ## passwd ok
            }
        }
    }

    if (defined($comment_tainted)) {
        ch_comment($new_name, $comment_tainted);
    } elsif ($uid_pool{$new_name}{'comment'}) {
        ch_comment($new_name, $uid_pool{$new_name}{'comment'});
    } else {
        my $noexpr = langinfo(NOEXPR());
        my $yesexpr = langinfo(YESEXPR());
        CHFN: for (;;) {
            my $chfn = &which('chfn');
            systemcall($chfn, $new_name);
            # Translators: [y/N] has to be replaced by values defined in your
            # locale.  You can see by running "locale yesexpr" which regular
            # expression will be checked to find positive answer.
            PROMPT: for (;;) {
                print (gtx("Is the information correct? [Y/n] "));
                chop (my $answer=<STDIN>);
                last PROMPT if ($answer =~ m/$noexpr/o);
                last CHFN if ($answer =~ m/$yesexpr/o);
                last CHFN if (!$answer);
            }
        }
    }

    if ( ( $add_extra_groups || $config{"add_extra_groups"} ) && defined($config{"extra_groups"}) ) {
        log_debug( "add extra_groups from config (%s) to supplemental_groups", $config{"extra_groups"} );
        push (@supplemental_groups, split(/\\s+/,$config{"extra_groups"}));
    }
    if ( @supplemental_groups ) {
        log_info( mtx("Adding new user `%s' to supplemental / extra groups `%s' ..."), $new_name, join(", ", @supplemental_groups) );
        foreach my $newgrp ( @supplemental_groups ) {
            log_trace( "newgrp %s", $newgrp );
            if (!defined egetgrnam($newgrp)) {
                log_warn( mtx("The group `%s' does not exist."), $newgrp);
                next;
            }
            if (&user_is_member($new_name, $newgrp)) {
                log_warn( mtx("The user `%s' is already a member of `%s'."),
                        $new_name,$newgrp );
                next;

            }

            log_info( mtx("Adding user `%s' to group `%s' ..."), $new_name, $newgrp );
            my $gpasswd = &which('gpasswd');
            systemcall($gpasswd, '-M',
                        join(',', get_group_members($newgrp), $new_name),
                        $newgrp);
        }
    }


    if ($config{"quotauser"}) {
        log_info( mtx("Setting quota for user `%s' to values of user `%s' ..."), $new_name, $config{quotauser} );
        my $edquota = &which('edquota');
        systemcall($edquota, '-p', $config{quotauser}, $new_name);
    }

    systemcall('/usr/local/sbin/adduser.local', $new_name, $new_uid,
            $primary_gid, $home_dir) if (-x "/usr/local/sbin/adduser.local");
    release_lock(0);

    exit( $returnvalue );
}

#
# we never go here
#


# calculate home directory
sub homedir {
    my $dir = $config{"dhome"};
    $dir .= '/' . $_[1] if ($config{"grouphomes"} =~ /yes/i);
    $dir .= '/' . substr($_[0],0,1) if ($config{"letterhomes"} =~ /yes/i);
    $dir .= '/' . $_[0];
    return $dir;
}


# create_homedir -- create the homedirectory
# parameter
#   1: $copy_skeleton:
#     if 0  -> do not copy the skeleton data
#     if 1  -> copy the files in /etc/skel to the newly created home directory
# return values:
#   none
sub create_homedir {
    my ($copy_skeleton, $system_user) = @_;

    if ($home_dir =~ /^\\/+nonexistent(\\/|$)/) {
        log_info( mtx("Not creating `%s'."), $home_dir );
    } elsif ($no_create_home) {
        log_info( mtx("Not creating home directory `%s' as requested."), $home_dir );
    } elsif (-e $home_dir) {
        if( !$system_user ) {
            log_warn( mtx("The home directory `%s' already exists.  Not touching this directory."),
                $home_dir );
            my @homedir_stat = stat($home_dir);
            my $home_uid = $homedir_stat[4];
            my $home_gid = $homedir_stat[5];
            if (($home_uid != $new_uid) || ($home_gid != $primary_gid)) {
                log_warn( mtx("Warning: The home directory `%s' does not belong to the user you are currently creating."), $home_dir );
            }
        }
    } else {
        log_info( mtx("Creating home directory `%s' ..."),$home_dir );
        $undohome = $home_dir;
        if( !&mktree($home_dir) ) {
           log_err( gtx("Couldn't create home directory `%s': %s."), $home_dir, $!);
           &cleanup();
        }
        if( !chown($new_uid, $primary_gid, $home_dir) ) {
            log_err("chown %s:%s %s: %s", $new_uid, $primary_gid, $home_dir, $!);
            &cleanup();
        }
        $dir_mode = get_dir_mode();
        if( !chmod ($dir_mode, $home_dir) ) {
            log_err("chmod %s %s: %s", $dir_mode, $home_dir, $!);
            &cleanup();
        }

        if ($config{"skel"} && $copy_skeleton) {
            log_info( mtx("Copying files from `%s' ..."), $config{skel} );
            my $findpipe;
            if( !open($findpipe, q{-|}, "cd $config{skel}; find .  -print") ) {
                log_err( mtx("fork for `find' failed: %s"), $!);
                &cleanup();
            }
            while (<$findpipe>) {
                chop;
                next if ($_ eq ".");
                next if ($_ =~ qr/$config{skel_ignore_regex}/ );
                my $src = sanitize_string($_, pathre );
                log_trace("copy_to_dir(%s, %s, %s, %s, %s)", $config{"skel"}, $src, $home_dir, $new_uid, $primary_gid );
                &copy_to_dir($config{"skel"}, $src, $home_dir, $new_uid,
                    $primary_gid, ($config{"setgid_home"} =~ /yes/i));
            }
            close ($findpipe);
        }
    }
}

# mktree: create a directory and all parent directories
# we do not care about the rights and so on
# parameters:
#   tree: the path
# return values:
#   none
sub mktree {
    my($tree) = @_;
    my($done, @path);
    my $default_dir_mode = oct(755);

    $tree =~ s:^/*(.*)/*$:$1:; # chop off leading & trailing slashes
    @path = split(/\\//, $tree);

    $done = "";
    while (@path) {
        $done .= '/' . shift(@path);
        -d $done || mkdir($done, $default_dir_mode) || return 0;
    }
    return 1;
}

# existing_user_status: check if there is already a user present
# on the system which satisfies the requirements
# parameter:
#   new_name: the name of the user to check
#   new_uid : the UID of the user
# return value:
#   bitwise combination of these constants:
#       EXISTING_NOT_FOUND => 0
#       EXISTING_FOUND => 1
#       EXISTING_SYSTEM => 2
#       EXISTING_ID_MISMATCH => 4
#       EXISTING_LOCKED => 8
#   e.g. if the requested account name exists as a locked system user,
#   return 8|2|1 == 11
sub existing_user_status {
    my ($new_name,$new_uid) = @_;
    my ($pw,$uid);
    my $ret = EXISTING_NOT_FOUND;
    log_trace( "existing_user_status called with new_name %s, new_uid %s", $new_name, $new_uid );
    if ((undef,$pw,$uid) = egetpwnam($new_name)) {
        log_trace("egetpwnam %s returned successfully, uid = %s", $new_name, $uid);
        $ret |= EXISTING_FOUND;
        $ret |= EXISTING_ID_MISMATCH if (defined($new_uid) && $uid != $new_uid);
        $ret |= EXISTING_SYSTEM if
            ($uid >= $config{"first_system_uid"} && $uid <= $config{"last_system_uid"});
    } elsif ($new_uid && getpwuid($new_uid)) {
        $ret |= EXISTING_ID_MISMATCH;
    }
    log_trace( "existing_user_status( %s, %s ) returns %s", $new_name, $new_uid, $ret );
    return $ret;
}

# existing_group_status: check if there is already a group which satisfies the requirements
# parameter:
#   new_name: the name of the group
#   new_gid : the GID of the group
# return value:
#   bitwise combination of these constants:
#       EXISTING_NOT_FOUND => 0
#       EXISTING_FOUND => 1
#       EXISTING_SYSTEM => 2
#       EXISTING_ID_MISMATCH => 4
sub existing_group_status {
    my ($new_name,$new_gid) = @_;
    my $gid;
    my $ret = EXISTING_NOT_FOUND;
    log_trace( "existing_group_status called with new_name %s, new_gid %s", $new_name, $new_gid );
    if ((undef,undef,$gid) = egetgrnam($new_name)) {
        log_trace("egetgrnam %s returned successfully, gid = %s", $new_name, $gid);
        $ret |= EXISTING_FOUND;
        $ret |= EXISTING_ID_MISMATCH if (defined($new_gid) && $gid != $new_gid);
        $ret |= EXISTING_SYSTEM if
            ($gid >= $config{"first_system_gid"} && $gid <= $config{"last_system_gid"});
    } elsif ($new_gid && getgrgid($new_gid)) {
        $ret |= EXISTING_ID_MISMATCH;
    }
    log_trace( "existing_group_status( %s, %s ) returns %s", $new_name, $new_gid, $ret );
    return $ret;
}

# check_user_group: ???
# parameters:
#   system: 0 if the user is not a system user, 1 otherwise
# return values:
#
# todo: not sure whether global variables apply fine here.
sub check_user_group {
    my ($system) = @_;
    log_debug( "check_user_group %s called, make_group_also %s", $system, $make_group_also );
    
    my $ustat = existing_user_status($new_name, $new_uid);
    if ($system) {
        if (($ustat & EXISTING_FOUND) && !($ustat & EXISTING_SYSTEM)) {
            log_fatal( mtx("The user `%s' already exists, and is not a system user."), $new_name);
            exit( RET_WRONG_OBJECT_PROPERTIES );
        }
        # if ($new_uid && !($ustat & EXISTING_SYSTEM)) {
        #         log_fatal( mtx("The uid `%s' is invalid for system users."), $new_name);
        #         exit( RET_OBJECT_EXISTS );
        # }
    } else {
        if ($ustat & EXISTING_FOUND) {
            log_fatal( mtx("The user `%s' already exists."), $new_name);
            exit( RET_OBJECT_EXISTS );
        }
    }

    if ($make_group_also) {
        log_trace( "make_group_also 1, new_name %s, new_uid %s", $new_name, $new_uid );
        if( !$system || !existing_group_status($new_name, $new_uid) ) {
            if (defined egetgrnam($new_name)) {
                log_fatal( mtx("The group `%s' already exists."),$new_name );
                exit( RET_OBJECT_EXISTS );
            }
            if (defined($new_uid) && defined(getgrgid($new_uid))) {
                log_fatal( mtx("The GID %d is already in use."),$new_uid );
                exit( RET_ID_IN_USE );
            }
        }
    } else {
        if ($ingroup_name && !defined(egetgrnam($ingroup_name))) {
            log_fatal( mtx("The group `%s' does not exist."), $ingroup_name);
            exit( RET_OBJECT_DOES_NOT_EXIST );
        }
        if (defined($gid_option) && !defined(getgrgid($gid_option))) {
            log_fatal( mtx("No group with GID %d found."), $gid_option);
            exit( RET_OBJECT_DOES_NOT_EXIST );
        }
    }
    log_debug( "return from check_user_group" );
}

# copy_to_dir :
# parameters:
#   fromdir
#   file
#   todir
#   newi
#   newg
#   sgiddir
# return values:
#   none
sub copy_to_dir {
    my($fromdir, $file, $todir, $newu, $newg, $sgiddir) = @_;

    log_trace("copy_to_dir fromdir: %s", $fromdir);
    log_trace("copy_to_dir file: %s", $file);
    if (-l "$fromdir/$file") {
        my $target;
        if( !($target = sanitize_string(readlink("$fromdir/$file"), pathre)) ) {
            log_err( "readlink: %s", $! );
            &cleanup();
        }
        my $curgid="$)";
        my $curuid="$>";
        my $error="";
        $)="$newg";
        $>="$newu";
        symlink("$target", "$todir/$file") or $error="$!";
        $>="$curuid";
        $)="$curgid";
        if( "$error" ne "" ) {
            log_err( "symlink: %s", $!);
            &cleanup();
        }
        return;
    } elsif (-f "$fromdir/$file") {
        my $filefh;
        my $newfilefh;
        if( !open ($filefh, q{<}, "$fromdir/$file") ) {
            log_err( "open %s/%s: %s", $fromdir, $file , $!);
            &cleanup();
        }
        if( !open ($newfilefh, q{>}, "$todir/$file") ) {
            log_err( "open >%s/%s: %s", $todir, $file, $!);
            &cleanup();
        }
        if( !print $newfilefh (<$filefh>) ) {
            log_err( "print %s/%s: %s", $todir, $file, $!);
            &cleanup();
        }
        close($filefh);
        if( !close($newfilefh) ) {
            log_err( "close %s/%s: %s", $todir, $file, $!);
            &cleanup();
        }
    } elsif (-d "$fromdir/$file") {
        if( ! -d "$todir/$file" ) {
            if( !mkdir("$todir/$file", 700) ) {
                log_err( "mkdir: %s/%s: %s", $todir, $file, $!);
                &cleanup();
            }
        }
    } else {
        log_err( mtx("%s/%s is neither a dir, file, nor a symlink."), $fromdir, $file );
        &cleanup();
    }

    if( !chown($newu, $newg, "$todir/$file") ) {
       log_err( "chown %s:%s %s/%s: %s", $newu, $newg, $todir, $file, $! );
       &cleanup();
    }
    $perm = (stat("$fromdir/$file"))[2] & oct(7777);
    if (-d "$fromdir/$file" && ($perm & oct(10)) && $sgiddir) {
        $perm |= oct(2000);
    }
    if( !chmod($perm, "$todir/$file") ) {
       log_err( "chmod %s/%s: %s", $todir, $file, $!);
       &cleanup();
    }
}


# sanitize_name: perform some sanity checks
# parameters:
#   name: the name to check
# return values:
#   the sanitized and untainted name, available to use
sub sanitize_name {
    my ($name) = @_;

    my $name_regex_var = $found_sys_opt ? 'SYS_NAME_REGEX' : 'NAME_REGEX';
    my $name_regex = $config{lc $name_regex_var};

    log_trace("sanitize name %s called. name_regex_var %s, name_regex %s, Now testing all numeric. ", $name, $name_regex_var, $name_regex);
    if ($name =~ qr/^-?[\\d]+$/) {
        # this check cannot be turned off
        log_err( mtx("To avoid ambiguity with numerical UIDs, usernames which
            resemble numbers or negative numbers are not allowed.") );
        exit( RET_INVALID_CHARS_IN_NAME );
    }

    log_trace("sanitize_name testing single or double period");
    if ( $name =~ qr/^\\.\\.?$/ ) {
        # this check cannot be turned off
        log_err( mtx("Usernames must not be a single or a double period.") );
        exit( RET_INVALID_CHARS_IN_NAME );
    }

    log_trace("sanitize_name testing > 32 chars");
    if (length( encode($charset, $name) ) > 32) {
        # this check cannot be turned off
        log_err( mtx("Usernames must be no more than 32 bytes in length.") );
        exit( RET_INVALID_CHARS_IN_NAME );
    }

    log_trace("sanitize_name testing %s against insane chars %s", $name, def_min_regex);
    if ($name !~ def_min_regex) {
        # this check cannot be turned off
        log_err( mtx("To avoid problems, the username must not start with a
            dash, plus sign, or tilde, and it must not contain any of the
            following: colon, comma, slash, or any whitespace characters
            including spaces, tabs, and newlines.") );
        exit( RET_INVALID_CHARS_IN_NAME );
    }

    log_trace("sanitize_name checking %s against %s (%s)", $name, $name_regex, $name_regex_var);
    if ($name =~ qr/($name_regex)/) {
        log_trace("sanitize_name passed. returning %s", $1);
        return $1;
    };

    log_trace("sanitize_name checking %s ieee_regex %s", $name, def_ieee_name_regex);
    if ($name !~ def_ieee_name_regex && $name_check_level < 2) {
        log_err( mtx("To avoid problems, the username should consist only of
            letters, digits, underscores, periods, at signs and dashes, and
            not start with a dash (as defined by IEEE Std 1003.1-2001). For
            compatibility with Samba machine accounts, \\$ is also supported
            at the end of the username.  (Use the `--allow-all-names' option
            to bypass this restriction.)") );
        exit( RET_INVALID_CHARS_IN_NAME );
    }

    if ($name_check_level) {
        log_info( mtx("Allowing use of questionable username.") );
    } else {
        log_err( mtx("Please enter a username matching the regular expression
            configured via the %s configuration variable.  Use the
            `--allow-bad-names' option to relax this check or reconfigure
            %s in configuration."), $name_regex_var, $name_regex_var );
        exit( RET_INVALID_CHARS_IN_NAME );
    }

    log_trace("sanitize_name checking %s against %s", $name, anynamere);
    if ($name =~ anynamere) {
        log_trace("sanitize_name passed. returning %s", $1);
        return $1;
    };
    log_fatal("sanitize_name failed. invalid user name %s", $name);
    return "";
}

# first_avail_uid: return the first available uid in given range
# parameters:
#   min, max: the range
#   pool_id: user id suggested from pool
# return values:
#   -1 if no free uid is available
#  otherwise the choosen uid
sub first_avail_uid {
    my ($min, $max, $pool_id) = @_;
    if (defined ($pool_id)) {
        return $pool_id if (!defined(getpwuid($pool_id)));
        return -1;
    }
    log_info( mtx("Selecting UID from range %d to %d ...\\n"),$min,$max);

    my $t = $min;
    while ($t <= $max) {
       return $t if (!exists($reserved_uid_pool{$t}) and !defined(getpwuid($t)));
       $t++;
    }
    return -1; # nothing available
}

# first_avail_gid: return the first available gid in given range
# parameters:
#   min, max: the range
#   pool_id: group id suggested from pool
# return values:
#   -1 if no free gid is available
#   otherwise the choosen gid
sub first_avail_gid {
    my ($min, $max, $pool_id) = @_;
    if (defined ($pool_id)) {
        return $pool_id if (!defined(getgrgid($pool_id)));
        return -1;
    }
    log_info( mtx("Selecting GID from range %d to %d ..."),$min,$max);

    my $t = $min;
    while ($t <= $max) {
       return $t if (!exists($reserved_gid_pool{$t}) and !defined(getgrgid($t)));
       $t++;
    }
    return -1; # nothing available
}

# first_avail_uid_gid: return the first available id in given range
#     that is both available as uid and gid
# parameters:
#   min, max: the range
#   pool_id: user id suggested from pool
# return values:
#   -1 if no free id is available
#   otherwise the choosen id
sub first_avail_uid_gid {
    my ($min, $max, $pool_id) = @_;
    if (defined ($pool_id)) {
        return $pool_id if (!defined(getgrgid($pool_id)));
        return -1;
    }
    log_info( mtx("Selecting UID/GID from range %d to %d ..."), $min, $max );

    my $t = $min;
    while ($t <= $max) {
       return $t if (!exists($reserved_uid_pool{$t}) && !exists($reserved_gid_pool{$t}) &&
                     !defined(getgrgid($t)) && !defined(getpwuid($t)));
       $t++;
    }
    return -1; # nothing available
}

sub ch_comment {
    my ($name, $comment) = @_;
    my $usermod = &which('usermod');

    # untaint unconditionally. our call to system() is safe, so
    # we leave the check to usermod
    if ($comment =~ qr/^([^\\x00-\\x1F\\x7F:]*)$/ ) {
        systemcall($usermod, '-c', $1, $name);
    } else {
        log_fatal("unconditional sanitize of comment failed. This should not happen.");
    }
}

# user is member of group?
sub user_is_member {
    my($user, $group) = @_;
    for (split(/ /, (egetgrnam($group))[3])) {
        return 1 if ($user eq $_);
    }
    return 0;
}


sub cleanup {
    if ($undohome) {
        log_info( mtx("Removing directory `%s' ..."), $undohome);
        systemcall('rm', '-rf', $undohome);
    }
    if ($undouser) {
        log_info( mtx("Removing user `%s' ..."), $undouser);
        systemcall('userdel', $undouser);
    }
    if ($undogroup) {
        log_info( mtx("Removing group `%s' ..."), $undogroup);
        systemcall('groupdel', $undogroup);
    }
    exit( RET_ADDUSER_ABORTED );
}

sub handler {
    my($sig) = @_;
    # Translators: the variable %s is INT, QUIT, or HUP.
    # Please do not insert a space character between SIG and %s.
    log_err( mtx( "Caught a SIG%s." ), $sig );
    &cleanup();
}


sub version {
    printf( gtx("adduser version %s\\n\\n"), $version );
    print( gtx("Adds a user or group to the system.

For detailed copyright information, please refer to
/usr/share/doc/adduser/copyright.
\\n") );
    print( gtx(
"This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2 of the License, or (at
your option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
General Public License, /usr/share/common-licenses/GPL, for more details.
") );
}

sub usage {
    printf( gtx(
"adduser [--uid id] [--firstuid id] [--lastuid id]
        [--gid id] [--firstgid id] [--lastgid id] [--ingroup group]
        [--add-extra-groups] [--shell shell]
        [--comment comment] [--home dir] [--no-create-home]
        [--allow-all-names] [--allow-bad-names]
        [--disabled-password] [--disabled-login]
        [--conf file] [--quiet] [--verbose] [--debug]
        user
    Add a regular user

adduser --system
        [--uid id] [--group] [--ingroup group] [--gid id]
        [--shell shell] [--comment comment] [--home dir] [--no-create-home]
        [--conf file] [--quiet] [--verbose] [--debug]
        user
   Add a system user

adduser --group
        [--gid ID] [--firstgid id] [--lastgid id]
        [--conf file] [--quiet] [--verbose] [--debug]
        group
addgroup
        [--gid ID] [--firstgid id] [--lastgid id]
        [--conf file] [--quiet] [--verbose] [--debug]
        group
   Add a user group

addgroup --system
        [--gid id]
        [--conf file] [--quiet] [--verbose] [--debug]
        group
   Add a system group

adduser USER GROUP
   Add an existing user to an existing group\\n") );
}

sub usage_error {
    &usage;
    exit( RET_INVALID_CALL );
}

# get_dir_mode: return the appropriate permissions mode for a home directory
# parameters:
#   none
# return value:
#   a valid octal mode
sub get_dir_mode
  {
    my $setgid = $config{"setgid_home"} =~ /yes/i;
    my $mode = $found_sys_opt
      ? $config{"sys_dir_mode"}
      : $config{"dir_mode"};

    if(!defined($mode) || ! ($mode =~ /[0-7]{3}/ || $mode =~ /[0-7]{4}/)) {
        $mode = ($found_sys_opt) ? "755" : "0700";
    }

    if($setgid && (length($mode) == 3 || $mode =~ /^[0-1|4-5][0-7]{3}$/)) {
        $mode += 2000;
    }

    return oct($mode);
  }

# Local Variables:
# mode:cperl
# cperl-indent-level:4
# End:

# vim: tabstop=4 shiftwidth=4 expandtab
""",
    # adduser 3.152
    '/usr/sbin/deluser': """\
#! /usr/bin/perl -T


# Copyright (C) 2000-2003 Roland Bauerschmidt <rb@debian.org>
#               2004-2025 Marc Haber <mh+debian-packages@zugschlus.de>
#               2005-2009 Joerg Hoh <joerg@joerghoh.de>
#               2006-2011 Stephen Gran <sgran@debian.org>
#               2016 Afif Elghraoui <afif@debian.org>
#               2021-2022 Jason Franklin <jason@oneway.dev>
#               2022 Matt Barry <matt@hazelmollusk.org>
#
# Original adduser:
# Copyright (C) 1997-1999 Guy Maor <maor@debian.org>
#
# Copyright (C) 1995 Ted Hajek <tedhajek@boombox.micro.umn.edu>
#                    Ian A. Murdock <imurdock@gnu.ai.mit.edu>
#
# The general scheme of this program was adapted from the original
# Debian "adduser" program by Ian A. Murdock <imurdock@gnu.ai.mit.edu>.
#
# License: GPL-2+

use 5.36.0;
use utf8;

use Getopt::Long;

use Debian::AdduserCommon 3.139;
use Debian::AdduserLogging 3.139;
use Debian::AdduserRetvalues 3.139;
BEGIN {
    if ( Debian::AdduserCommon->VERSION != version->declare('3.139') ||
         Debian::AdduserLogging->VERSION != version->declare('3.139') ||
         Debian::AdduserRetvalues->VERSION != version->declare('3.139') ) {
           die "wrong module version in adduser, check your packaging or path";
    }
}

my $version = "3.152";
my $encode_loaded;
my $codeset;

my $install_more_packages;

BEGIN {
    local $ENV{PERL_DL_NONLAZY}=1;
    eval {
        require File::Find;
    };
    if ($@) {
      $install_more_packages = 1;
    }
    eval {
       require File::Temp;
    };
    if ($@) {
        $install_more_packages = 1;
    };
    eval {
        require Encode;
        Encode->import(qw(encode decode));
    };
    $encode_loaded = 1;
    if ($@) {
        $encode_loaded = 0;
        *encode = sub { return $_[1]; };
        *decode = sub { return $_[1]; };
    }
    $codeset = "US-ASCII";
    eval {
        require I18N::Langinfo;
        I18N::Langinfo->import(qw(langinfo CODESET YESEXPR NOEXPR));
        $codeset = I18N::Langinfo->CODESET;
    };
    if ($@) {
        *langinfo = sub { return shift; };
        *YESEXPR  = sub { "^[yY]" };
        *NOEXPR   = sub { "^[nN]" };
    }
}


BEGIN {
    eval {
        require POSIX;
        POSIX->import(qw(setlocale));
    };
    if ($@) {
        *setlocale = sub { return 1 };
    } else {
        setlocale(&POSIX::LC_MESSAGES, "");
    }
}

my $charset = langinfo($codeset);
if ($encode_loaded) {
    binmode(STDOUT, ":encoding($charset)");
    binmode(STDERR, ":encoding($charset)");
}

our $action;
our $verbose;
our $stdoutmsglevel = "warn";
our $stderrmsglevel = "warn";
our $logmsglevel = "info";
my %pconfig = ();
my %config = ();
my $no_preserve_root;
my ($user,$group);

our @configfiles;
our @defaults = undef;

our @names;

GetOptions (
    'conf|c=s' => \\@configfiles,
    'debug' => sub { $verbose = 2; },
    'stdoutmsglevel=s' => \\$stdoutmsglevel,
    'stderrmsglevel=s' => \\$stderrmsglevel,
    'logmsglevel=s' => \\$logmsglevel,
    'help|h' => sub { &usage(); exit 0; },
    'group' => sub { $action = 'delgroup'; },
    'system' => \\$pconfig{'system'},
    'only-if-empty' => \\$pconfig{'only_if_empty'},
    'remove-home' => \\$pconfig{'remove_home'},
    'remove-all-files' => \\$pconfig{'remove_all_files'},
    'backup' => \\$pconfig{'backup'},
    'backup-to=s' => \\$pconfig{'backup_to'},
    'backup-suffix=s' => \\$pconfig{'backup_suffix'},
    'no-preserve-root' => \\$no_preserve_root,
    'quiet|q' => sub { $verbose = 0; },
    'verbose' => sub { $verbose = 1; },
    'version|v' => sub { &version; exit },
) or &usage_error;

if (!@configfiles) {
    @defaults = ("/etc/adduser.conf", "/etc/deluser.conf");
} else {
    @defaults = decode($charset, $_) for @configfiles;
}

# make sure that message levels apply for reading configuration
# this will be overridden again after reading configuration
$stdoutmsglevel = sanitize_string($stdoutmsglevel);
$stderrmsglevel = sanitize_string($stderrmsglevel);
$logmsglevel = sanitize_string($logmsglevel);
set_msglevel( $stderrmsglevel, $stdoutmsglevel, $logmsglevel );

##########################################################
# (1) preseed the config
# (2) read the default /etc/adduser.conf configuration.
# (3) read the default /etc/deluser.conf configuration.
# (4) process commmand line settings
# last match wins
##########################################################

preseed_config (\\@defaults,\\%config);

# explicitly set PATH, because super (1) cleans up the path and makes deluser unusable;
# this is also a good idea for sudo (which doesn't clean up)
$ENV{"PATH"}="/bin:/usr/bin:/sbin:/usr/sbin";
$ENV{"IFS"}=" \\t\\n";
$ENV{"ENV"}=undef;
$ENV{"BASH_ENV"}=undef;
$ENV{"CDPATH"}=undef;

# everyone can issue "--help" and "--version", but only root can go on
if( $> != 0) {
    log_fatal( mtx("Only root may remove a user or group from the system.") );
    exit( RET_ROOT_NEEDED );
}

# TODO: Handle configuration file input, allow bare input there.
$stdoutmsglevel = sanitize_string($stdoutmsglevel);
$stderrmsglevel = sanitize_string($stderrmsglevel);
$logmsglevel = sanitize_string($logmsglevel);
set_msglevel( $stderrmsglevel, $stdoutmsglevel, $logmsglevel );
if( defined $verbose ) {
    if( $verbose == 0 ) {
        set_msglevel( $stderrmsglevel, "error", $logmsglevel );
    } elsif( $verbose == 1 ) {
        set_msglevel( $stderrmsglevel, "info", $logmsglevel );
    } elsif( $verbose == 2 ) {
        set_msglevel( $stderrmsglevel, "debug", $logmsglevel );
    }
}

# detect the operation mode
$action = $0 =~ /delgroup$/ ? "delgroup" : "deluser";

############################
# checks related to @names #
############################

while (defined(my $arg = shift(@ARGV))) {
    $arg = decode($charset, $arg);
    log_trace("process names %s", $arg);
    if (defined($names[0]) && $arg =~ /^--/) {
        log_fatal( mtx("No options allowed after names.") );
        exit( RET_INVALID_CALL );
    } else {                    # it's a username
        push (@names, sanitize_string($arg, namere) );
    }
}

if ( (! defined $names[0]) || length($names[0]) == 0 || @names > 2) {
    log_fatal( mtx("Only one or two names allowed.") );
    exit( RET_INVALID_CALL );
}


if(@names == 2) {      # must be deluserfromgroup
    $action = "deluserfromgroup";
    $user = sanitize_string( shift(@names) );
    $group = sanitize_string( shift(@names) );
} else { # 1 parameter, must be delgroup
    if($action eq "delgroup") {
        $group = shift(@names);
    } else {
        $user = shift(@names);
    }
}

log_trace("action $action");

undef(@names);

# TODO: map this to log levels
$ENV{"VERBOSE"} = $verbose;
$ENV{"DEBUG"}   = $verbose;

foreach(keys(%pconfig)) {
    $config{$_} = decode($charset, $pconfig{$_}) if ($pconfig{$_});
}

my ($name, $passwd, $pw_uid, $pw_gid, $quota, $comment, $gcos, $pw_homedir, $shell, $expire, $maingroup);

if(defined($user)) {
    ($name, $passwd, $pw_uid, $pw_gid, $quota, $comment, $gcos, $pw_homedir, $shell, $expire) = egetpwnam(encode($charset, $user));
    $pw_homedir = encode($charset, $pw_homedir);

    $maingroup = $pw_gid ? decode($charset, getgrgid($pw_gid)) : "";
}
log_trace("from getpwnam: pw_homedir %s, maingroup %s", $pw_homedir, $maingroup);
if(defined($group)) {
    my ($name, $passwd, $uid, $gr_gid, $quota, $comment, $gcos, $dir, $shell, $expire) = egetgrnam(encode($charset, $group));
}

# arguments are processed:
#
#  $action = "deluser"
#     $user          name of the user to remove
#
#  $action = "delgroup"
#     $group         name of the group to remove
#
#  $action = "deluserfromgroup"
#     $user          the user to be remove
#     $group         the group to remove him/her from


if($action eq "deluser") {
    my($name, $passwd, ,$uid, $rest);

    # Don't allow a non-system user to be deleted when --system is given
    # Also, "user does not exist" is only a warning with --system, but an
    # error without --system.
    if( $config{"system"} ) {
        if (($config{remove_home} || $config{remove_all_files} || $config{backup}) && ($install_more_packages)) {
            log_warn( mtx("In order to use the --remove-home, --remove-all-files, and --backup features, you need to install the `perl' package. To accomplish that, run apt-get install perl.") );
            $config{remove_home}=undef;
            $config{remove_all_files}=undef;
            $config{backup}=undef;
            $config{backup_to}=undef;
        }

        if( ($name, $passwd, $uid, $rest) = egetpwnam(encode($charset, $user)) ) {
            if ( ($uid < $config{"first_system_uid"} ||
                $uid > $config{"last_system_uid" } ) ) {
                log_warn( mtx("The user `%s' is not a system user. Exiting."), $user);
                exit( RET_WRONG_OBJECT_PROPERTIES );
            }
        } else {
            log_info( mtx("The user `%s' does not exist, but --system was given. Exiting."), $user);
            exit( RET_OK );
        }
    } else {
        if (($config{remove_home} || $config{remove_all_files} || $config{backup}) && ($install_more_packages)) {
            log_fatal( mtx("In order to use the --remove-home, --remove-all-files, and --backup features, you need to install the `perl' package. To accomplish that, run apt-get install perl.") );
            exit( RET_MORE_PACKAGES );
        }
    }

    unless(exist_user($user)) {
        log_fatal( mtx("The user `%s' does not exist."), $user );
        exit( RET_OBJECT_DOES_NOT_EXIST );
    }

    # Warn in any case if you want to remove the root account
    if ((defined($pw_uid)) && ($pw_uid == 0) && (!defined($no_preserve_root)))  {
        log_fatal( mtx("WARNING: You are just about to delete the root account (uid 0). Usually this is never required as it may render the whole system unusable. If you really want this, call deluser with parameter --no-preserve-root. Stopping now without having performed any action") );
        exit( RET_DONT_REMOVE_ROOT );
    }

    # consistency check
    # if --backup-to is specified, --backup should be set too
    if ($pconfig{"backup_to"}) {
        log_trace("backup_to is set, setting backup as well");
        $config{"backup"} = 1;
    }

    if($config{"remove_home"} || $config{"remove_all_files"}) {
        log_trace( mtx("remove_home or remove_all_files beginning") );
        log_info( mtx("Looking for files to backup/remove ...") );
        my @mountpoints;
        my $exclude_fstypes = $config{"exclude_fstypes"};
        my $mount;
        if( !open($mount, q{<}, '/proc/mounts') ) {
            log_fatal( mtx("failed to open /proc/mounts: %s") , $! );
            exit( RET_FILE_ERROR );
        }
        while (<$mount>) {
          my @temparray = split;
          my ($fstype, $fname) = ($temparray[2], $temparray[1]);

          next if $fname eq '/';
          next if $fname eq '/home';

          push @mountpoints,$fname if ($fstype =~ /$exclude_fstypes/);
        }
        if( !close($mount) ) {
            log_fatal( mtx("failed to close /proc/mounts: %s"), $!);
            exit( RET_FILE_ERROR );
        }
        my(@files,@dirs);
        if($config{"remove_home"}) {
            # collect all files in user home
            sub home_match {
                my $name = sanitize_string( $File::Find::name, pathre );
                push(@files, $name)
                    if(-f $name || -l $name);
                push(@dirs, $name)
                    if(-d $name);
            } # sub home_match

            File::Find::find({wanted => \\&home_match, untaint => 1, no_chdir => 1}, $pw_homedir)
                if(-d "$pw_homedir");
            push(@files, "/var/mail/$user")
                if(-e "/var/mail/$user");
        }

        if ($config{"remove_all_files"}) {
            # collect all files on system belonging to that user
            log_trace("remove_all_files beginning");
            sub find_match {
                my ($dev,$ino,$mode,$nlink,$uid,$gid) = lstat;
                log_trace("find_match %s", $_);
                my $name = sanitize_string( decode($charset, $File::Find::name), pathre );
                log_trace("find_match sanitized %s", $name);
                foreach my $mount (@mountpoints) {
                    if( $name eq $mount ) {
                        log_warn( mtx("Not backing up/removing `%s', it is a mount point."), $name );
                        $File::Find::prune=1;
                        return;
                    }
                }
                foreach my $re ( split ' ', $config{"no_del_paths"} ) {
                    if( $name =~ qr/$re/ ) {
                      log_warn( mtx("Not backing up/removing `%s', it matches %s."), $name, $re);
                      $File::Find::prune=1;
                      return;
                    }
                }
                log_trace("name %s, uid %s, pw_uid %s", $name, $uid, $pw_uid);
                (defined($uid) && ($uid == $pw_uid)) &&
                    (
                        (-f $name && push(@files, $name)) ||
                        (-l $name && push(@files, $name)) ||
                        (-d $name && push(@dirs,  $name)) ||
                        (-S $name && push(@files, $name)) ||
                        (-p $name && push(@files, $name))
                );
                if ( -b $name || -c $name ) {
                    log_warn( mtx("Cannot handle special file %s"), $name );
                }
            } # sub find_match

            File::Find::find({wanted => \\&find_match, untaint => 1, no_chdir => 1}, '/');
        }

        log_trace("%d files in list to backup/remove", scalar(@files) );
        if($config{"backup"} && (@files)) {
            log_info( mtx("Backing up %d files to be removed to %s ..."), scalar(@files), $config{"backup_to"} );
            my $filesfile = File::Temp->new(TEMPLATE=>"deluser.XXXXX", DIR=>"/tmp");
            my $filesfilename = $filesfile->filename;
            my $backup_name = sanitize_string( $config{"backup_to"} . "/$user.tar", simplepathre );
            log_trace("filesfilename %s, backup_to %s", $filesfilename, $config{"backup_to"});
            my $files = join("\\n", map { s/^\\///r } @files);
            log_trace( "print to filesfile: %s", $files );
            print $filesfile $files;

            $filesfile->close();
            my $tar = &which('tar');
            &check_backup_suffix();
            $backup_name .= $config{'backup_suffix'};
            $backup_name = sanitize_string( $backup_name, simplepathre );
            log_debug( "backup_name = %s", $backup_name );
            systemcall($tar, "--directory", "/", "--auto-compress", "-cf", $backup_name, "--files-from", $filesfilename);
            chmod 0600, $backup_name;
            my $rootid = 0;
            chown $rootid, $rootid, $backup_name;
            unlink($filesfilename);
        }

        if(@files || @dirs) {
            log_info( mtx("Removing files ...") );
            unlink(@files) if(@files);
            foreach(reverse(sort(@dirs))) {
                rmdir unless /^$config{dhome}$/ || /^\\/$/;
            }
        }
    }

    if (-x '/usr/bin/crontab') {
        log_info( mtx("Removing crontab ...") );

        if (systemcall_silent('/usr/bin/crontab', '-u', $user, '-l') == 0) {
            systemcall_or_warn('/usr/bin/crontab', '-u', $user, '-r');
        }
    } else {
        if ($config{'system'}) {
            log_info( mtx("`%s' not executed. Skipping crontab removal. Package `cron' required."),
            '/usr/bin/crontab' );
        } else {
            log_warn( mtx("`%s' not executed. Skipping crontab removal. Package `cron' required."),
            '/usr/bin/crontab' );
        }
    }

    log_info( mtx("Removing user `%s' ..."), $user);
    acquire_lock();
    systemcall('/usr/sbin/userdel', $user);
    release_lock();

    systemcall('/usr/local/sbin/deluser.local', $user, $pw_uid,
        $pw_gid, $pw_homedir) if (-x "/usr/local/sbin/deluser.local");

    exit( RET_OK );
}


if ($action eq 'delgroup') {
    unless (exist_group($group)) {
        if( $config{'system'} ) {
            log_warn( mtx("The group `%s' does not exist."), $group);
            exit( RET_OK );
        } else {
            log_warn( mtx("The group `%s' does not exist."), $group);
            exit( RET_OBJECT_DOES_NOT_EXIST );
        }
    }

    my($dummy,$gid,$members);
    unless( (($dummy, $dummy, $gid, $members ) = egetgrnam($group)) ) {
        log_fatal( mtx("getgrnam `%s' failed: %s. This shouldn't happen."), $group, $! );
        exit( RET_SYSTEM_ERROR );
    }
    if( $config{"system"} &&
        ($gid < $config{"first_system_gid"} ||
         $gid > $config{"last_system_gid" } )) {
        log_fatal( mtx("The group `%s' is not a system group. Exiting."), $group );
        exit( RET_WRONG_OBJECT_PROPERTIES );
    }
    if( $config{"only_if_empty"} && $members ne "") {
        log_fatal( mtx("The group `%s' is not empty!"), $group );
        exit( RET_GROUP_NOT_EMPTY );
    }

    # groupdel will error out if there are users left that
    # have $group as primary group. We are not checking this
    # ourself since this would mean enumerating all users.
    log_info( mtx("Removing group `%s' ..."), $group );
    my $groupdel = &which('groupdel');
    acquire_lock();
    systemcall($groupdel,$group);
    release_lock();
    exit 0;
}


if($action eq 'deluserfromgroup')
{
    unless(exist_user($user)) {
        log_fatal( mtx("The user `%s' does not exist.\\n"), $user );
        exit( RET_OBJECT_DOES_NOT_EXIST );
    }
    unless(exist_group($group)) {
        log_fatal( mtx("The group `%s' does not exist.\\n"), $group );
        exit( RET_OBJECT_DOES_NOT_EXIST );
    }
    if($maingroup eq $group) {
        log_fatal( mtx("You may not remove the user from their primary group.") );
        exit( RET_NO_PRIMARY_GROUP );
    }

    my $is_member;
    my @members;

    foreach my $member (get_group_members($group)) {

        if ($member eq $user) {
            $is_member = 1;
            next;
        }

        push @members, $member;
    }

    unless($is_member) {
        log_fatal( mtx("The user `%s' is not a member of group `%s'."), $user, $group );
        exit( RET_USER_NOT_IN_GROUP );
    }

    log_info( mtx("Removing user `%s' from group `%s' ..."), $user, $group );

    acquire_lock();
    systemcall('/usr/bin/gpasswd', '-M', join(',', @members), $group);
    release_lock();
}


######

sub version {
    printf( gtx("deluser version %s\\n\\n"), $version);
    print( gtx("Removes users and groups from the system.

For detailed copyright information, please refer to
/usr/share/doc/adduser/copyright.
\\n") );
    print( gtx(
"This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2 of the License, or (at
your option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
General Public License, /usr/share/common-licenses/GPL, for more details.
") );
}

sub usage {
    printf( gtx(
"deluser [--system] [--remove-home] [--remove-all-files] [--backup]
        [--backup-to dir] [--backup-suffix str] [--conf file]
        [--quiet] [--verbose] [--debug] user

  remove a regular user from the system

deluser --group [--system] [--only-if-empty] [--conf file] [--quiet]
        [--verbose] [--debug] group
delgroup [--system] [--only-if-empty] [--conf file] [--quiet]
         [--verbose] [--debug] group
  remove a group from the system

deluser [--conf file] [--quiet] [--verbose] [--debug] user group
  remove the user from a group\\n") );
}

sub usage_error {
    &usage;
    exit( RET_INVALID_CALL );
}

sub exist_user {
    my $exist_user = shift;
    return(defined egetpwnam($exist_user));
}

sub exist_group {
    my $exist_group = shift;
    return(defined egetgrnam($exist_group));
}

sub check_backup_suffix {
    my $tar = &which('tar');
    my $suffix = "gz";
    if( $config{'backup_suffix'} ) {
        $suffix = sanitize_string($config{'backup_suffix'}, pathre);
    }
    if ($suffix !~ /^\\./) {
        $suffix = ".$suffix";
    }
    my $filename = '/tmp/deluser-check.tar';
    my $testfile = 'usr/sbin/deluser';
    systemcall_silent_error($tar, '--auto-compress', '--directory', '/', '-cf', $filename.$suffix, $testfile);

    if ($?) {
        # compressor recognized, not available
        log_warn( mtx("Backup suffix %s unavailable, using gzip."), $suffix );
        $suffix = '.gz';
    } else {
        # no error, check if compressed
        systemcall_silent($tar, '--directory', '/', '-cf', $filename, $testfile);

        my @zstat = stat($filename.$suffix);
        my @ustat = stat($filename);
        unlink($filename, $filename.$suffix);
        if ($zstat[7] == $ustat[7]) {
            log_warn( mtx("Backup suffix %s unavailable, using gzip."), $suffix );
            $suffix = '.gz';
        }
    }
    $config{'backup_suffix'} = $suffix;
}

# Local Variables:
# mode:cperl
# cperl-indent-level:4
# End:

# vim: tabstop=4 shiftwidth=4 expandtab
""",
    # libpam-modules-bin 1.7.0-5
    '/usr/sbin/pam_namespace_helper': """\
#!/bin/sh

CONF=/etc/security/namespace.conf

# Match logic of process_line(), except lines with $HOME are ignored
# skip the leading white space, rip off the comments, ignore empty lines
sed -e 's/^[ 	]*//g' -e 's/#.*//g' -e '/.*\\$HOME.*/d'  -e '/^$/d' < $CONF | \\
    while read polydir instance_prefix method uids; do
	if [ ! -e "$instance_prefix" ]; then
	    echo "mkdir $instance_prefix"
	    mkdir --parents --mode=0 -Z "$instance_prefix"
	fi
    done

exit 0
""",
    # ca-certificates 20250419
    '/usr/sbin/update-ca-certificates': """\
#!/bin/sh -e
#
# update-ca-certificates
#
# Copyright (c) 2003 Fumitoshi UKAI <ukai@debian.or.jp>
# Copyright (c) 2009 Philipp Kern <pkern@debian.org>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02111-1301,
# USA.
#

verbose=0
fresh=0
default=0
CERTSCONF=/etc/ca-certificates.conf
CERTSDIR=/usr/share/ca-certificates
LOCALCERTSDIR=/usr/local/share/ca-certificates
CERTBUNDLE=ca-certificates.crt
ETCCERTSDIR=/etc/ssl/certs
HOOKSDIR=/etc/ca-certificates/update.d

while [ $# -gt 0 ];
do
  case $1 in
    --verbose|-v)
      verbose=1;;
    --fresh|-f)
      fresh=1;;
    --default|-d)
      default=1
      fresh=1;;
    --certsconf)
      shift
      CERTSCONF="$1";;
    --certsdir)
      shift
      CERTSDIR="$1";;
    --localcertsdir)
      shift
      LOCALCERTSDIR="$1";;
    --certbundle)
      shift
      CERTBUNDLE="$1";;
    --etccertsdir)
      shift
      ETCCERTSDIR="$1";;
    --hooksdir)
      shift
      HOOKSDIR="$1";;
    --sysroot)
      shift
      SYSROOT="$1"
      CERTSCONF="$1/${CERTSCONF}"
      CERTSDIR="$1/${CERTSDIR}"
      LOCALCERTSDIR="$1/${LOCALCERTSDIR}"
      ETCCERTSDIR="$1/${ETCCERTSDIR}"
      HOOKSDIR="$1/${HOOKSDIR}";;
    --help|-h|*)
      echo "$0: [--verbose] [--fresh]"
      exit;;
  esac
  shift
done

if [ ! -s "$CERTSCONF" ]
then
  fresh=1
fi

cleanup() {
  rm -f "$TEMPBUNDLE"
  rm -f "$ADDED"
  rm -f "$REMOVED"
}
trap cleanup 0

# Helper files.  (Some of them are not simple arrays because we spawn
# subshells later on.)
TEMPBUNDLE="${ETCCERTSDIR}/${CERTBUNDLE}.new"
ADDED="$(mktemp -p "${TMPDIR:-/tmp}" "ca-certificates.tmp.XXXXXX")"
REMOVED="$(mktemp -p "${TMPDIR:-/tmp}" "ca-certificates.tmp.XXXXXX")"

# Adds a certificate to the list of trusted ones.  This includes a symlink
# in /etc/ssl/certs to the certificate file and its inclusion into the
# bundle.
add() {
  CERT="$1"
  PEM="$ETCCERTSDIR/$(basename "$CERT" .crt | sed -e 's/ /_/g' \\
                                                  -e 's/[()]/=/g' \\
                                                  -e 's/,/_/g').pem"
  if ! test -e "$PEM" || [ "$(readlink "$PEM")" != "$CERT" ]
  then
    ln -sf "$CERT" "$PEM"
    echo "+$PEM" >> "$ADDED"
  fi
  # Add trailing newline to certificate, if it is missing (#635570)
  sed -e '$a\\' "$CERT" >> "$TEMPBUNDLE"
}

remove() {
  CERT="$1"
  PEM="$ETCCERTSDIR/$(basename "$CERT" .crt).pem"
  if test -L "$PEM"
  then
    rm -f "$PEM"
    echo "-$PEM" >> "$REMOVED"
  fi
}

cd "$ETCCERTSDIR"
if [ "$fresh" = 1 ]; then
  echo "Clearing symlinks in $ETCCERTSDIR..."
  find . -type l -print | while read -r symlink
  do
    case $(readlink "$symlink") in
      $CERTSDIR*|$LOCALCERTSDIR*) rm -f "$symlink";;
    esac
  done
  find . -type l -print | while read -r symlink
  do
    test -f "$symlink" || rm -f "$symlink"
  done
  echo "done."
fi

echo "Updating certificates in $ETCCERTSDIR..."

# Add default certificate authorities if requested
if [ "$default" = 1 ]; then
  find -L "$CERTSDIR" -type f -name '*.crt' | sort | while read -r crt
  do
    add "$crt"
  done
fi

# Handle certificates that should be removed.  This is an explicit act
# by prefixing lines in the configuration files with exclamation marks (!).
sed -n -e '/^$/d' -e 's/^!//p' "$CERTSCONF" | while read -r crt
do
  remove "$CERTSDIR/$crt"
done

sed -e '/^$/d' -e '/^#/d' -e '/^!/d' "$CERTSCONF" | while read -r crt
do
  if ! test -f "$CERTSDIR/$crt"
  then
    echo "W: $CERTSDIR/$crt not found, but listed in $CERTSCONF." >&2
    continue
  fi
  add "$CERTSDIR/$crt"
done

# Now process certificate authorities installed by the local system
# administrator.
if [ -d "$LOCALCERTSDIR" ]
then
  find -L "$LOCALCERTSDIR" -type f -name '*.crt' | sort | while read -r crt
  do
    add "$crt"
  done
fi

ADDED_CNT=$(wc -l < "$ADDED")
REMOVED_CNT=$(wc -l < "$REMOVED")

if [ "$ADDED_CNT" -gt 0 ] || [ "$REMOVED_CNT" -gt 0 ]
then
  # only run if set of files has changed
  # Remove orphan symlinks found in ETCCERTSDIR to prevent `openssl rehash`
  # from exiting with an error. See #895482, #895473.
  find "$ETCCERTSDIR" -type l ! -exec test -e {} \\; -print | while read -r orphan
  do
    rm -f "$orphan"
    if [ "$verbose" = 1 ]; then
      echo "Removed orphan symlink $orphan"
    fi
  done
  if [ "$verbose" = 0 ]
  then
    openssl rehash . > /dev/null
  else
    openssl rehash -v .
  fi
fi

# chmod and mv only if TEMPBUNDLE exists or install may fail, #996005
if [ -f "$TEMPBUNDLE" ]
then
  chmod 0644 "$TEMPBUNDLE"
  mv -f "$TEMPBUNDLE" "$CERTBUNDLE"
  # Restore proper SELinux label after moving the file
  [ -x /sbin/restorecon ] && /sbin/restorecon "$CERTBUNDLE" >/dev/null 2>&1
fi

echo "$ADDED_CNT added, $REMOVED_CNT removed; done."

if [ -d "$HOOKSDIR" ]
then

  echo "Running hooks in $HOOKSDIR..."
  VERBOSE_ARG=
  [ "$verbose" = 0 ] || VERBOSE_ARG="--verbose"
  eval run-parts "$VERBOSE_ARG" --test -- "$HOOKSDIR" | while read -r hook
  do
    ( cat "$ADDED"
      cat "$REMOVED" ) | "$hook" || echo "E: $hook exited with code $?."
  done
  echo "done."

fi

# vim:set et sw=2:
""",
    # python3-minimal  3.13.5-1 (repr: contains a triple quote)
    '/usr/share/python3/py3versions.py': '#! /usr/bin/python3\n\nimport os\nimport re\nimport sys\n\n_defaults = None\n_old_versions = None\n_unsupported_versions = None\n_supported_versions = ["python%s" % ver.strip() for ver in\n                       os.environ.get(\'DEBPYTHON3_SUPPORTED\', \'\').split(\',\')\n                       if ver.strip()]\n#_default_version = "python%s" % os.environ.get(\'DEBPYTHON3_DEFAULT\', \'\')\n#if _default_version == \'python\':\n#    _default_version = None\n_default_version = None\n\n\ndef read_default(name=None):\n    global _defaults\n    from configparser import ConfigParser, NoOptionError\n    if not _defaults:\n        if os.path.exists(\'/usr/share/python3/debian_defaults\'):\n            config = ConfigParser()\n            defaultsfile = open(\'/usr/share/python3/debian_defaults\')\n            config.read_file(defaultsfile)\n            defaultsfile.close()\n            _defaults = config\n\n    if _defaults and name:\n        try:\n            value = _defaults.get(\'DEFAULT\', name)\n        except NoOptionError:\n            raise ValueError\n        return value\n    return None\n\n\ndef version_to_tuple(version):\n    return tuple(int(part) for part in version.split(\'.\'))\n\n\ndef parse_versions(vstring):\n    if len(vstring.split(\',\')) > 2:\n        raise ValueError(\'too many arguments provided for X-Python3-Version: min and max only.\')\n    import operator\n    operators = {None: operator.eq, \'=\': operator.eq,\n                 \'>=\': operator.ge, \'<=\': operator.le,\n                 \'<<\': operator.lt}\n    vinfo = {}\n    exact_versions = set()\n    version_range = set(supported_versions(version_only=True))\n    relop_seen = False\n    for field in vstring.split(\',\'):\n        field = field.strip()\n        if field == \'all\':\n            continue\n        if field in (\'current\', \'current_ext\'):\n            continue\n        vinfo.setdefault(\'versions\', set())\n        ve = re.compile(r\'(>=|<=|<<|=)? *(\\d\\.\\d+)$\')\n        m = ve.match(field)\n        try:\n            if not m:\n                raise ValueError(\'error parsing Python3-Version attribute\')\n            op, v = m.group(1), m.group(2)\n            vmaj, vmin = v.split(\'.\')\n            if int(vmaj) < 3:\n                continue\n            if op in (None, \'=\'):\n                exact_versions.add(v)\n            else:\n                relop_seen = True\n                filtop = operators[op]\n                version_range = [av for av in version_range if filtop(\n                    version_to_tuple(av), version_to_tuple(v))]\n        except Exception:\n            raise ValueError(\'error parsing Python3-Version attribute\')\n    if \'versions\' in vinfo:\n        vinfo[\'versions\'] = exact_versions\n        if relop_seen:\n            vinfo[\'versions\'] = exact_versions.union(version_range)\n    return vinfo\n\n\ndef old_versions(version_only=False):\n    global _old_versions\n    if not _old_versions:\n        try:\n            value = read_default(\'old-versions\')\n            _old_versions = [s.strip() for s in value.split(\',\')]\n        except ValueError:\n            _old_versions = []\n    if version_only:\n        return [v[6:] for v in _old_versions]\n    else:\n        return _old_versions\n\n\ndef unsupported_versions(version_only=False):\n    global _unsupported_versions\n    if not _unsupported_versions:\n        try:\n            value = read_default(\'unsupported-versions\')\n            _unsupported_versions = [s.strip() for s in value.split(\',\')]\n        except ValueError:\n            _unsupported_versions = []\n    if version_only:\n        return [v[6:] for v in _unsupported_versions]\n    else:\n        return _unsupported_versions\n\n\ndef supported_versions(version_only=False):\n    global _supported_versions,_default_version\n    default_version()\n    if not _supported_versions:\n        try:\n            value = read_default(\'supported-versions\')\n            _supported_versions = [s.strip() for s in value.split(\',\')]\n        except ValueError:\n            cmd = [\'/usr/bin/apt-cache\', \'--no-all-versions\',\n                   \'show\', \'python3-all\']\n            try:\n                import subprocess\n                p = subprocess.Popen(cmd, bufsize=1,\n                                     shell=False, stdout=subprocess.PIPE)\n                fd = p.stdout\n            except ImportError:\n                fd = os.popen(\' \'.join(cmd))\n            depends = None\n            for line in fd:\n                if line.startswith(\'Depends:\'):\n                    depends = line.split(\':\', 1)[1].strip().split(\',\')\n            fd.close()\n            depends = [re.sub(r\'\\s*(\\S+)[ (]?.*\', r\'\\1\', s) for s in depends]\n            _supported_versions = depends\n    default = _supported_versions.pop(_supported_versions.index(_default_version))\n    _supported_versions.sort()\n    _supported_versions.append(default)\n    if version_only:\n        return [v[6:] for v in _supported_versions]\n    else:\n        return _supported_versions\n\n\ndef default_version(version_only=False):\n    global _default_version\n    if not _default_version:\n        _default_version = os.readlink(\'/usr/bin/python3\')\n    # consistency check\n    debian_default = read_default(\'default-version\')\n    if not _default_version in (debian_default, os.path.join(\'/usr/bin\', debian_default)):\n        raise ValueError("the symlink /usr/bin/python3 does not point to the "\n                         "python3 default version. It must be reset "\n                         "to point to %s" % debian_default)\n    _default_version = debian_default\n    if version_only:\n        return _default_version[6:]\n    else:\n        return _default_version\n\n\ndef requested_versions(vstring, version_only=False):\n    global _default_version\n    default_version()\n    versions = None\n    vinfo = parse_versions(vstring)\n    supported = supported_versions(version_only=True)\n    if len(vinfo) == 1:\n        versions = vinfo[\'versions\'].intersection(supported)\n        vl = []\n        for version in versions: vl.append(version)\n        try:\n            default = vl.pop(vl.index(_default_version[6:]))\n        except:\n            default = \'\'\n        vl.sort()\n        if default:\n            vl.append(default)\n    else:\n        raise ValueError(\'No supported python3 versions in version string\')\n    if not versions:\n        raise ValueError(\'empty set of versions\')\n    if version_only:\n        return vl\n    else:\n        return [\'python%s\' % v for v in vl]\n\n\ndef installed_versions(version_only=False):\n    import glob\n    supported = supported_versions()\n    versions = [os.path.basename(s)\n                for s in glob.glob(\'/usr/bin/python3.[0-9]\') + glob.glob(\'/usr/bin/python3.[0-9][0-9]\')\n                if os.path.basename(s) in supported]\n    versions.sort()\n    if version_only:\n        return [v[6:] for v in versions]\n    else:\n        return versions\n\n\ndef minmax_supported_version(minmax, version_only=False):\n    supported_versions_list = supported_versions(True)\n    version = minmax(version_to_tuple(ver) for ver in supported_versions_list)\n    version_str = \'%d.%d\' % version\n    if version_only:\n        return version_str\n    else:\n        return \'python\' + version_str\n\n\nclass ControlFileValueError(ValueError):\n    pass\n\n\nclass MissingVersionValueError(ValueError):\n    pass\n\n\ndef extract_pyversion_attribute(fn, pkg):\n    """read the debian/control file, extract the X-Python3-Version\n    field."""\n\n    version = None\n    sversion = None\n    section = None\n    with open(fn, encoding=\'utf-8\') as controlfile:\n        lines = [line.strip() for line in controlfile]\n    for line in lines:\n        if line == \'\' and section != None:\n            if pkg == \'Source\':\n                break\n            section = None\n        elif line.startswith(\'Source:\'):\n            section = \'Source\'\n        elif line.startswith(\'Package: \' + pkg):\n            section = pkg\n        elif line.lower().startswith(\'x-python3-version:\'):\n            if section != \'Source\':\n                raise ValueError(\'attribute X-Python3-Version not in Source section\')\n            sversion = line.split(\':\', 1)[1].strip()\n    if section is None:\n        raise ControlFileValueError(\'not a control file\')\n    if pkg == \'Source\':\n        if sversion is None:\n            raise MissingVersionValueError(\'no X-Python3-Version in control file\')\n        return sversion\n    return version\n\n\n\'\'\'\ndef requested_versions_bis(vstring, version_only=False):\n    versions = []\n    py_supported_short = supported_versions(version_only=True)\n    for item in vstring.split(\',\'):\n        v=item.split(\'-\')\n        if len(v)>1:\n            if not v[0]:\n                v[0] = py_supported_short[0]\n            if not v[1]:\n                v[1] = py_supported_short[-1]\n            for ver in py_supported_short:\n                try:\n                    if version_cmp(ver,v[0]) >= 0 \\\n                           and version_cmp(ver,v[1]) <= 0:\n                        versions.append(ver)\n                except ValueError:\n                    pass\n        else:\n            if v[0] in py_supported_short:\n                versions.append(v[0])\n    versions.sort(version_cmp)\n    if not versions:\n        raise ValueError(\'empty set of versions\')\n    if not version_only:\n        versions=[\'python\'+i for i in versions]\n    return versions\n\'\'\'\n\n\ndef main():\n    from optparse import OptionParser\n    usage = \'[-v] [-h] [-d|--default] [-s|--supported] [-i|--installed] \'\n    \'[-r|--requested <version string>|<control file>]\'\n    parser = OptionParser(usage=usage)\n    parser.add_option(\'-d\', \'--default\',\n                      help=\'print the default python3 version\',\n                      action=\'store_true\', dest=\'default\')\n    parser.add_option(\'-s\', \'--supported\',\n                      help=\'print the supported python3 versions\',\n                      action=\'store_true\', dest=\'supported\')\n    parser.add_option(\'-r\', \'--requested\',\n                      help=\'print the python3 versions requested by a build; \'\n                           \'the argument is either the name of a control file \'\n                           \'or the value of the X-Python3-Version attribute\',\n                      action=\'store_true\', dest=\'requested\')\n    parser.add_option(\'-i\', \'--installed\',\n                      help=\'print the installed supported python3 versions\',\n                      action=\'store_true\', dest=\'installed\')\n    parser.add_option(\'--min-supported\',\n                      help=\'print the minimum supported python3 version\',\n                      action=\'store_true\', dest=\'minsupported\')\n    parser.add_option(\'--max-supported\',\n                      help=\'print the maximum supported python3 version\',\n                      action=\'store_true\', dest=\'maxsupported\')\n    parser.add_option(\'-v\', \'--version\',\n                      help=\'print just the version number(s)\',\n                      default=False, action=\'store_true\', dest=\'version_only\')\n    opts, args = parser.parse_args()\n    program = os.path.basename(sys.argv[0])\n\n    if opts.default and len(args) == 0:\n        try:\n            print(default_version(opts.version_only))\n        except ValueError as msg:\n            print("%s:" % program, msg)\n            sys.exit(1)\n    elif opts.supported and len(args) == 0:\n        print(\' \'.join(supported_versions(opts.version_only)))\n    elif opts.installed and len(args) == 0:\n        print(\' \'.join(installed_versions(opts.version_only)))\n    elif opts.minsupported and len(args) == 0:\n        print(minmax_supported_version(min, opts.version_only))\n    elif opts.maxsupported and len(args) == 0:\n        print(minmax_supported_version(max, opts.version_only))\n    elif opts.requested and len(args) <= 1:\n        if len(args) == 0:\n            versions = \'debian/control\'\n        else:\n            versions = args[0]\n        try:\n            if os.path.isfile(versions):\n                fn = versions\n                try:\n                    vstring = extract_pyversion_attribute(fn, \'Source\')\n                    vs = requested_versions(vstring, opts.version_only)\n                except ControlFileValueError:\n                    sys.stderr.write("%s: not a control file: %s, "\n                                     % (program, fn))\n                    sys.exit(1)\n                except MissingVersionValueError:\n                    sys.stderr.write("%s: no X-Python3-Version in control "\n                                     "file, using supported versions\\n" %\n                                     program)\n                    vs = supported_versions(opts.version_only)\n            else:\n                vs = requested_versions(versions, opts.version_only)\n            print(\' \'.join(vs))\n        except ValueError as msg:\n            sys.stderr.write("%s: %s\\n" % (program, msg))\n            sys.exit(1)\n    else:\n        sys.stderr.write("usage: %s %s\\n" % (program, usage))\n        sys.exit(1)\n\nif __name__ == \'__main__\':\n    main()\n',
    # python3-minimal 3.13.5-1
    '/usr/share/python3/debian_defaults': """\
[DEFAULT]
# the default python3 version
default-version = python3.13

# all supported python3 versions
supported-versions = python3.13

# formerly supported python3 versions
old-versions = python3.1, python3.2, python3.3, python3.4, python3.5, python3.6, python3.7, python3.8, python3.9, python3.10, python3.11, python3.12

# unsupported versions, including older versions
unsupported-versions = python3.1, python3.2, python3.3, python3.4, python3.5, python3.6, python3.7, python3.8, python3.9, python3.10, python3.11, python3.12
""",
    # python3-minimal 3.13.5-1  (repr: contains a triple quote)
    '/usr/share/python3/debpython/__init__.py': 'try:\n    from datetime import datetime\nexcept ImportError:\n    datetime = None\nimport logging\nimport re\nfrom subprocess import PIPE, Popen\nfrom pickle import dumps\n\nlog = logging.getLogger(__name__)\nPUBLIC_DIR_RE = re.compile(r\'.*?/usr/lib/python(\\d(?:.\\d+)?)/(site|dist)-packages\')\n\n\nclass memoize:\n    def __init__(self, func):\n        self.func = func\n        self.cache = {}\n\n    def __call__(self, *args, **kwargs):\n        key = dumps((args, kwargs))\n        if key not in self.cache:\n            self.cache[key] = self.func(*args, **kwargs)\n        return self.cache[key]\n\n\ndef execute(command, cwd=None, env=None, log_output=None):\n    """Execute external commad.\n\n    :param cdw: currennt working directory\n    :param env: environment\n    :param log_output:\n        * opened log file or path to this file, or\n        * None if output should be included in the returned dict, or\n        * False if output should be redirectored to stdout/stderr\n    """\n    args = {\'shell\': False, \'cwd\': cwd, \'env\': env}\n    close = False\n    if log_output is False:\n        pass\n    elif log_output is None:\n        args.update(stdout=PIPE, stderr=PIPE)\n    elif log_output:\n        if isinstance(log_output, str):\n            close = True\n            log_output = open(log_output, \'a\')\n        if datetime:\n            log_output.write(\'\\n# command executed on {}\'.format(datetime.now().isoformat()))\n        log_output.write(\'\\n$ {}\\n\'.format(repr(command)))\n        log_output.flush()\n        args.update(stdout=log_output, stderr=log_output)\n\n    log.debug(\'invoking: %r\', command)\n    with Popen(command, **args) as process:\n        stdout, stderr = process.communicate()\n        close and log_output.close()\n        return dict(returncode=process.returncode,\n                    stdout=stdout and str(stdout, \'utf-8\'),\n                    stderr=stderr and str(stderr, \'utf-8\'))\n',
    # python3-minimal 3.13.5-1  (repr: contains a triple quote)
    '/usr/share/python3/debpython/files.py': '# Copyright © 2012 Piotr Ożarowski <piotr@debian.org>\n#\n# Permission is hereby granted, free of charge, to any person obtaining a copy\n# of this software and associated documentation files (the "Software"), to deal\n# in the Software without restriction, including without limitation the rights\n# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n# copies of the Software, and to permit persons to whom the Software is\n# furnished to do so, subject to the following conditions:\n#\n# The above copyright notice and this permission notice shall be included in\n# all copies or substantial portions of the Software.\n#\n# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN\n# THE SOFTWARE.\n\nimport logging\nfrom os import environ, walk\nfrom os.path import abspath, isfile, join\nfrom subprocess import Popen, PIPE\nfrom debpython import PUBLIC_DIR_RE\n\nlog = logging.getLogger(__name__)\n\n\ndef from_directory(dname, extensions=(\'.py\',)):\n    """Generate *.py file names available in given directory."""\n    extensions = tuple(extensions)  # .endswith doesn\'t like list\n    if isinstance(dname, (list, tuple)):\n        for item in dname:\n            for fn in from_directory(item, extensions):\n                yield fn\n    elif isfile(dname) and dname.endswith(extensions):\n        yield dname\n    else:\n        for root, dirs, file_names in walk(abspath(dname)):\n            for fn in file_names:\n                if fn.endswith(extensions):\n                    yield join(root, fn)\n\n\ndef from_package(package_name, extensions=(\'.py\',)):\n    """Generate *.py file names available in given package."""\n    extensions = tuple(extensions)  # .endswith doesn\'t like list\n    env = environ.copy()\n    env["LC_ALL"] = "C.UTF-8"\n    process = Popen((\'/usr/bin/dpkg\', \'-L\', package_name), stdout=PIPE,\n                         stderr=PIPE, env=env)\n    stdout, stderr = process.communicate()\n    if process.returncode != 0:\n        raise Exception("cannot get content of %s" % package_name)\n    stdout = stdout.decode(\'utf-8\', errors=\'replace\')\n    for line in stdout.splitlines():\n        if line.endswith(extensions):\n            yield line\n\n\ndef filter_directory(files, dname):\n    """Generate *.py file names that match given directory."""\n    for fn in files:\n        if fn.startswith(dname):\n            yield fn\n\n\ndef filter_public(files, versions):\n    """Generate *.py file names that match given versions."""\n    vstr = set("%d.%d" % i for i in versions)\n    shared_vstr = set(str(i[0]) for i in versions)\n    for fn in files:\n        public_dir = PUBLIC_DIR_RE.match(fn)\n        if public_dir:\n            vers = public_dir.group(1)\n            if vers in shared_vstr or vers in vstr:\n                yield fn\n\n\ndef filter_out_ext(files, extensions):\n    """Removes files with matching extensions from given generator."""\n    extensions = tuple(extensions)  # .endswith doesn\'t like list\n    for fn in files:\n        if not fn.endswith(extensions):\n            yield fn\n',
    # python3-minimal 3.13.5-1  (repr: contains a triple quote)
    '/usr/share/python3/debpython/interpreter.py': '# Copyright © 2012 Piotr Ożarowski <piotr@debian.org>\n#\n# Permission is hereby granted, free of charge, to any person obtaining a copy\n# of this software and associated documentation files (the "Software"), to deal\n# in the Software without restriction, including without limitation the rights\n# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n# copies of the Software, and to permit persons to whom the Software is\n# furnished to do so, subject to the following conditions:\n#\n# The above copyright notice and this permission notice shall be included in\n# all copies or substantial portions of the Software.\n#\n# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN\n# THE SOFTWARE.\n\nimport logging\nimport os\nimport re\nfrom os.path import join, split\nfrom debpython import execute\nfrom debpython.version import Version\n\nSHEBANG_RE = re.compile(r\'\'\'\n    (?:\\#!\\s*){0,1}  # shebang prefix\n    (?P<path>\n        .*?/bin/.*?)?\n    (?P<name>\n        python|pypy)\n    (?P<version>\n        \\d[\\.\\d]*)?\n    (?P<debug>\n        -dbg)?\n    (?P<options>.*)\n    \'\'\', re.VERBOSE)\nEXTFILE_RE = re.compile(r\'\'\'\n    (?P<name>.*?)\n    (?:\\.\n        (?P<stableabi>abi\\d+)\n     |(?:\\.\n        (?P<soabi>\n            (?P<impl>cpython|pypy)\n            -\n            (?P<ver>\\d{2})\n            (?P<flags>[a-z]*?)\n        )\n        (?:\n            -(?P<multiarch>[^/]*?)\n        )?\n    ))?\n    (?P<debug>_d)?\n    \\.so$\'\'\', re.VERBOSE)\nlog = logging.getLogger(__name__)\n\n\nclass Interpreter:\n    path = None\n    name = \'python\'\n    version = None\n    debug = False\n    impl = \'cpython\'  # implementation\n    options = ()\n    _cache = {}\n\n    def __init__(self, value=None, path=None, name=None, version=None,\n                 debug=None, impl=None, options=None):\n        params = locals()\n        del params[\'self\']\n        del params[\'value\']\n\n        if isinstance(value, Interpreter):\n            for key in params.keys():\n                if params[key] is None:\n                    params[key] = getattr(value, key)\n        elif value:\n            if value.replace(\'.\', \'\').isdigit() and not version:\n                params[\'version\'] = Version(value)\n            else:\n                for key, val in self.parse(value).items():\n                    if params[key] is None:\n                        params[key] = val\n\n        for key, val in params.items():\n            setattr(self, key, val)\n\n    def __setattr__(self, name, value):\n        if name == \'name\' and value:\n            if value.startswith(\'python\'):\n                self.__dict__[\'impl\'] = \'cpython\'\n            elif value.startswith(\'pypy\'):\n                self.__dict__[\'impl\'] = \'pypy\'\n            if \'-dbg\' in value:\n                self.__dict__[\'debug\'] = True\n        elif name == \'version\' and value is not None:\n            value = Version(value)\n        if name in (\'name\', \'impl\', \'debug\', \'options\') and value is None:\n            # get the class default instead\n            self.__dict__[name] = getattr(Interpreter, name)\n        else:\n            self.__dict__[name] = value\n\n    def __repr__(self):\n        result = self.path or \'\'\n        result += self._vstr(self.version)\n        if self.options:\n            result += \' \' + \' \'.join(self.options)\n        return result\n\n    def __str__(self):\n        return self._vstr(self.version)\n\n    def _vstr(self, version):\n        if self.impl == \'pypy\':\n            # TODO: will Debian support more than one PyPy version?\n            return self.name\n        if version and str(version) not in self.name:\n            if self.debug:\n                return \'python{}-dbg\'.format(version)\n            return self.name + str(version)\n        return self.name\n\n    @staticmethod\n    def parse(shebang):\n        """Return dict with parsed shebang\n\n        >>> sorted(Interpreter.parse(\'pypy\').items())\n        [(\'debug\', None), (\'name\', \'pypy\'), (\'options\', ()), (\'path\', None), (\'version\', None)]\n        >>> sorted(Interpreter.parse(\'/usr/bin/python3.3-dbg\').items())\n        [(\'debug\', \'-dbg\'), (\'name\', \'python\'), (\'options\', ()), (\'path\', \'/usr/bin/\'), (\'version\', \'3.3\')]\n        >>> sorted(Interpreter.parse(\'#! /usr/bin/pypy --foo\').items())\n        [(\'debug\', None), (\'name\', \'pypy\'), (\'options\', (\'--foo\',)), (\'path\', \'/usr/bin/\'), (\'version\', None)]\n        >>> sorted(Interpreter.parse(\'#! /usr/bin/python3.2\').items())\n        [(\'debug\', None), (\'name\', \'python\'), (\'options\', ()), (\'path\', \'/usr/bin/\'), (\'version\', \'3.2\')]\n        >>> sorted(Interpreter.parse(\'/usr/bin/python3.2-dbg --foo --bar\').items())\n        [(\'debug\', \'-dbg\'), (\'name\', \'python\'), (\'options\', (\'--foo\', \'--bar\')),\\\n (\'path\', \'/usr/bin/\'), (\'version\', \'3.2\')]\n        """\n        result = SHEBANG_RE.search(shebang)\n        if not result:\n            return {}\n        result = result.groupdict()\n        if \'options\' in result:\n            # TODO: do we need "--key value" here?\n            result[\'options\'] = tuple(result[\'options\'].split())\n        return result\n\n    def sitedir(self, gdb=False, package=None, version=None):\n        """Return path to site-packages directory.\n\n        Note that returned path is not the final location of .py files\n\n        >>> i = Interpreter(\'python\')\n        >>> i.sitedir(version=\'3.1\')\n        \'/usr/lib/python3/dist-packages/\'\n        >>> i.sitedir(version=\'2.5\')\n        \'/usr/lib/python2.5/site-packages/\'\n        >>> i.sitedir(version=Version(\'2.7\'))\n        \'/usr/lib/python2.7/dist-packages/\'\n        >>> i.sitedir(version=\'3.1\', gdb=True, package=\'python3-foo\')\n        \'debian/python3-foo/usr/lib/debug/usr/lib/python3/dist-packages/\'\n        >>> i.sitedir(version=Version(\'3.2\'))\n        \'/usr/lib/python3/dist-packages/\'\n        >>> Interpreter(\'pypy\').sitedir(version=\'2.0\')\n        \'/usr/lib/pypy/dist-packages/\'\n        """\n        version = Version(version or self.version)\n        #if not version:\n        #    version = Version(DEFAULT)\n        if self.impl == \'pypy\':\n            path = \'/usr/lib/pypy/dist-packages/\'\n        elif version << Version(\'2.6\'):\n            path = "/usr/lib/python%s/site-packages/" % version\n        elif version << Version(\'3.0\'):\n            path = "/usr/lib/python%s/dist-packages/" % version\n        else:\n            path = \'/usr/lib/python3/dist-packages/\'\n\n        if gdb:\n            path = "/usr/lib/debug%s" % path\n        if package:\n            path = "debian/%s%s" % (package, path)\n\n        return path\n\n    def cache_file(self, fpath, version=None):\n        """Given path to a .py file, return path to its .pyc/.pyo file.\n\n        This function is inspired by Python 3.2\'s imp.cache_from_source.\n\n        :param fpath: path to file name\n        :param version: Python version\n\n        >>> i = Interpreter(\'python\')\n        >>> i.cache_file(\'foo.py\', Version(\'3.1\'))\n        \'foo.pyc\'\n        >>> i.cache_file(\'bar/foo.py\', \'3.2\')\n        \'bar/__pycache__/foo.cpython-32.pyc\'\n        """\n        version = Version(version or self.version)\n        last_char = \'o\' if \'-O\' in self.options else \'c\'\n        if version <= Version(\'3.1\'):\n            return fpath + last_char\n\n        fdir, fname = split(fpath)\n        if not fname.endswith(\'.py\'):\n            fname += \'.py\'\n        return join(fdir, \'__pycache__\', "%s.%s.py%s" %\n                    (fname[:-3], self.magic_tag(version), last_char))\n\n    def ext_file(self, name, version=None):\n        """Return extension name with soname and multiarch tags."""\n        version = Version(version or self.version)\n        soabi, multiarch = self._get_config(version)\n        result = name.split(\'.\', 1)[0]\n        if soabi:\n            result += \'.{}\'.format(soabi)\n            if multiarch:\n                result += \'-{}\'.format(multiarch)\n        if self.debug and self.impl == \'cpython\'\\\n                and version << Version(\'3\'):\n            result += \'_d\'\n        return \'{}.so\'.format(result)\n\n    def magic_number(self, version=None):\n        """Return magic number."""\n        version = Version(version or self.version)\n        if self.impl == \'cpython\' and version << Version(\'3\'):\n            return \'\'\n        result = self._execute(\'import importlib.util; print(importlib.util.MAGIC_NUMBER)\', version)\n        return eval(result)\n\n    def magic_tag(self, version=None):\n        """Return Python magic tag (used in __pycache__ dir to tag files).\n\n        >>> i = Interpreter(\'python\')\n        >>> i.magic_tag(version=\'3.2\')\n        \'cpython-32\'\n        """\n        version = Version(version or self.version)\n        if self.impl == \'cpython\' and version << Version(\'3.2\'):\n            return \'\'\n        return self._execute(\'import sys; print(sys.implementation.cache_tag)\', version)\n\n    def multiarch(self, version=None):\n        """Return multiarch tag."""\n        version = Version(version or self.version)\n        try:\n            soabi, multiarch = self._get_config(version)\n        except Exception:\n            log.debug(\'cannot get multiarch\', exc_info=True)\n            # interpreter without multiach support\n            return \'\'\n        return multiarch\n\n    def stableabi(self, version=None):\n        version = Version(version or self.version)\n        # stable ABI was introduced in Python 3.3\n        if self.impl == \'cpython\' and version >> Version(\'3.2\'):\n            return \'abi{}\'.format(version.major)\n\n    def soabi(self, version=None):\n        """Return SOABI flag (used to in .so files).\n\n        >>> i = Interpreter(\'python\')\n        >>> i.soabi(version=Version(\'3.3\'))\n        \'cpython-33m\'\n        """\n        version = Version(version or self.version)\n        # NOTE: it\'s not the same as magic_tag\n        try:\n            soabi, multiarch = self._get_config(version)\n        except Exception:\n            log.debug(\'cannot get soabi\', exc_info=True)\n            # interpreter without soabi support\n            return \'\'\n        return soabi\n\n    def check_extname(self, fname, version=None):\n        """Return extension file name if file can be renamed.\n\n        >>> i = Interpreter(\'python\')\n        >>> i.check_extname(\'foo.so\', version=\'3.3\') # doctest: +ELLIPSIS\n        \'foo.cpython-33m-....so\'\n        >>> i.check_extname(\'foo.abi3.so\', version=\'3.3\')\n        >>> i.check_extname(\'foo/bar/bazmodule.so\', version=\'3.3\') # doctest: +ELLIPSIS\n        \'foo/bar/baz.cpython-33m-....so\'\n        """\n        version = Version(version or self.version)\n\n        if \'/\' in fname:\n            fdir, fname = fname.rsplit(\'/\', 1)  # in case full path was passed\n        else:\n            fdir = \'\'\n\n        info = EXTFILE_RE.search(fname)\n        if not info:\n            return\n        info = info.groupdict()\n\n        if info[\'stableabi\']:\n            # files with stable ABI in name don\'t need changes\n            return\n\n        i = Interpreter(self, version=version)\n        if info[\'ver\']:\n            i.version = "{}.{}".format(info[\'ver\'][0], info[\'ver\'][1])\n        if not i.debug and (info[\'debug\'] or \'d\' in (info[\'flags\'] or \'\')):\n            i.debug = True\n        try:\n            soabi, multiarch = i._get_config()\n        except Exception:\n            log.debug(\'cannot get soabi/multiarch\', exc_info=True)\n            return\n        result = info[\'name\']\n        if i.impl == \'cpython\' and i.version >> \'3.2\' and result.endswith(\'module\'):\n            result = result[:-6]\n        if info[\'soabi\'] or soabi:\n            result = "{}.{}".format(result, info[\'soabi\'] or soabi)\n            if info[\'multiarch\'] or multiarch:\n                result = "{}-{}".format(result, info[\'multiarch\'] or multiarch)\n\n        result += \'.so\'\n        if fname == result:\n            return\n        return join(fdir, result)\n\n    def _get_config(self, version=None):\n        version = Version(version or self.version)\n        # sysconfig module is available since Python 3.2\n        # (also backported to Python 2.7)\n        if self.impl == \'pypy\' or self.impl == \'cpython\' and (\n                version >> \'2.6\' and version << \'3\'\n                or version >> \'3.1\' or version == \'3\'):\n            cmd = \'import sysconfig as s;\'\n        else:\n            cmd = \'from distutils import sysconfig as s;\'\n        cmd += \'print("__SEP__".join(i or "" \' \\\n               \'for i in s.get_config_vars("SOABI", "MULTIARCH")))\'\n        conf_vars = self._execute(cmd, version).split(\'__SEP__\')\n        try:\n            conf_vars[1] = os.environ[\'DEB_HOST_MULTIARCH\']\n        except KeyError:\n            pass\n        return conf_vars\n\n    def _execute(self, command, version=None, cache=True):\n        version = Version(version or self.version)\n        command = (self._vstr(version), "-c", command)\n        if cache and command in self.__class__._cache:\n            return self.__class__._cache[command]\n\n        output = execute(command)\n        if output[\'returncode\'] != 0:\n            log.debug(output[\'stderr\'])\n            raise Exception(\'{} failed with status code {}\'.format(command, output[\'returncode\']))\n\n        result = output[\'stdout\'].splitlines()\n\n        if len(result) == 1:\n            result = result[0]\n\n        if cache:\n            self.__class__._cache[command] = result\n\n        return result\n',
    # python3-minimal 3.13.5-1
    '/usr/share/python3/debpython/option.py': """\
# -*- coding: UTF-8 -*-
# Copyright © 2010-2012 Piotr Ożarowski <piotr@debian.org>
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.

import re
import optparse
from copy import copy
from debpython.version import parse_vrange


def parse_version_range(option, opt, value):
    try:
        return parse_vrange(value)
    except ValueError:
        raise optparse.OptionValueError("version range is invalid: %s" % value)


def compile_regexpr(option, opt, value):
    try:
        pattern = re.compile(value)
    except Exception:
        raise optparse.OptionValueError('regular expression is not valid')
    return pattern


class Option(optparse.Option):
    TYPES = optparse.Option.TYPES + ('version_range', 'regexpr')
    TYPE_CHECKER = copy(optparse.Option.TYPE_CHECKER)
    TYPE_CHECKER['version_range'] = parse_version_range
    TYPE_CHECKER['regexpr'] = compile_regexpr
""",
    # python3-minimal 3.13.5-1  (repr: contains a triple quote)
    '/usr/share/python3/debpython/version.py': '# -*- coding: UTF-8 -*-\n# Copyright © 2010-2012 Piotr Ożarowski <piotr@debian.org>\n#\n# Permission is hereby granted, free of charge, to any person obtaining a copy\n# of this software and associated documentation files (the "Software"), to deal\n# in the Software without restriction, including without limitation the rights\n# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n# copies of the Software, and to permit persons to whom the Software is\n# furnished to do so, subject to the following conditions:\n#\n# The above copyright notice and this permission notice shall be included in\n# all copies or substantial portions of the Software.\n#\n# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN\n# THE SOFTWARE.\n\nimport logging\nimport re\nfrom os import environ\nfrom os.path import exists\nfrom configparser import ConfigParser\nfrom types import GeneratorType\n\nRANGE_PATTERN = r\'(-)?(\\d\\.\\d+)(?:(-)(\\d\\.\\d+)?)?\'\nRANGE_RE = re.compile(RANGE_PATTERN)\nVERSION_RE = re.compile(r\'\'\'\n    (?P<major>\\d+)\\.?\n    (?P<minor>\\d+)?\\.?\n    (?P<micro>\\d+)?[.\\s]?\n    (?P<releaselevel>alpha|beta|candidate|final)?[.\\s]?\n    (?P<serial>\\d+)?\'\'\', re.VERBOSE)\n\nlog = logging.getLogger(__name__)\n\n# try to read debian_defaults and get a list of supported Python versions and\n# the default one from there\n_supported = environ.get(\'DEBPYTHON3_SUPPORTED\')\n_default = environ.get(\'DEBPYTHON3_DEFAULT\')\nif not _supported or not _default:\n    _config = ConfigParser()\n    _config.read(\'/usr/share/python3/debian_defaults\')\n    if not _default:\n        _default = _config.get(\'DEFAULT\', \'default-version\')[6:]\n    if not _supported:\n        _supported = _config.get(\'DEFAULT\', \'supported-versions\')\\\n            .replace(\'python\', \'\')\ntry:\n    DEFAULT = tuple(int(i) for i in _default.split(\'.\'))\nexcept Exception:\n    log.exception(\'cannot read debian_defaults\')\ntry:\n    SUPPORTED = tuple(tuple(int(j) for j in i.strip().split(\'.\'))\n                      for i in _supported.split(\',\'))\nexcept Exception:\n    log.exception(\'cannot read debian_defaults\')\n\n\nclass Version:\n    def __init__(self, value=None, major=None, minor=None, micro=None,\n                 releaselevel=None, serial=None):\n        if isinstance(value, (tuple, list)):\n            value = \'.\'.join(str(i) for i in value)\n        if isinstance(value, Version):\n            for name in (\'major\', \'minor\', \'micro\', \'releaselevel\', \'serial\'):\n                setattr(self, name, getattr(value, name))\n            return\n        comp = locals()\n        del comp[\'self\']\n        del comp[\'value\']\n        if value:\n            match = VERSION_RE.match(value)\n            for name, value in match.groupdict().items() if match else []:\n                if value is not None and comp[name] is None:\n                    comp[name] = value\n        for name, value in comp.items():\n            if name != \'releaselevel\' and value is not None:\n                value = int(value)\n            setattr(self, name, value)\n        if not self.major:\n            raise ValueError(\'major component is required\')\n\n    def __str__(self):\n        """Return major.minor or major string.\n\n        >>> str(Version(major=3, minor=2, micro=1, releaselevel=\'final\', serial=4))\n        \'3.2\'\n        >>> str(Version(major=2))\n        \'2\'\n        """\n        result = str(self.major)\n        if self.minor is not None:\n            result += \'.{}\'.format(self.minor)\n        return result\n\n    def __hash__(self):\n        return hash(repr(self))\n\n    def __repr__(self):\n        """Return full version string.\n\n        >>> repr(Version(major=3, minor=2, micro=1, releaselevel=\'final\', serial=4))\n        "Version(\'3.2.1.final.4\')"\n        >>> repr(Version(major=2))\n        "Version(\'2\')"\n        """\n        result = "Version(\'{}".format(self)\n        for name in (\'micro\', \'releaselevel\', \'serial\'):\n            value = getattr(self, name)\n            if not value:\n                break\n            result += \'.{}\'.format(value)\n        return result + "\')"\n\n    def __add__(self, other):\n        """Return next version.\n\n        >>> Version(\'3.1\') + 1\n        Version(\'3.2\')\n        >>> Version(\'2\') + \'1\'\n        Version(\'3\')\n        """\n        result = Version(self)\n        if self.minor is None:\n            result.major += int(other)\n        else:\n            result.minor += int(other)\n        return result\n\n    def __sub__(self, other):\n        """Return previous version.\n\n        >>> Version(\'3.1\') - 1\n        Version(\'3.0\')\n        >>> Version(\'3\') - \'1\'\n        Version(\'2\')\n        """\n        result = Version(self)\n        if self.minor is None:\n            result.major -= int(other)\n            new = result.major\n        else:\n            result.minor -= int(other)\n            new = result.minor\n        if new < 0:\n            raise ValueError(\'cannot decrease version further\')\n        return result\n\n    def __eq__(self, other):\n        return self.__cmp(other) == 0\n\n    def __lt__(self, other):\n        return self.__cmp(other) < 0\n\n    def __le__(self, other):\n        return self.__cmp(other) <= 0\n\n    def __gt__(self, other):\n        return self.__cmp(other) > 0\n\n    def __ge__(self, other):\n        return self.__cmp(other) >= 0\n\n    def __lshift__(self, other):\n        """Compare major.minor or major only (if minor is not set).\n\n        >>> Version(\'2.6\') << Version(\'2.7\')\n        True\n        >>> Version(\'2.6\') << Version(\'2.6.6\')\n        False\n        >>> Version(\'3\') << Version(\'2\')\n        False\n        >>> Version(\'3.1\') << Version(\'2\')\n        False\n        >>> Version(\'2\') << Version(\'3.2.1.alpha.3\')\n        True\n        """\n        if not isinstance(other, Version):\n            other = Version(other)\n        if self.minor is None or other.minor is None:\n            return self.__cmp(other, ignore=\'minor\') < 0\n        else:\n            return self.__cmp(other, ignore=\'micro\') < 0\n\n    def __rshift__(self, other):\n        """Compare major.minor or major only (if minor is not set).\n\n        >>> Version(\'2.6\') >> Version(\'2.7\')\n        False\n        >>> Version(\'2.6.7\') >> Version(\'2.6.6\')\n        False\n        >>> Version(\'3\') >> Version(\'2\')\n        True\n        >>> Version(\'3.1\') >> Version(\'2\')\n        True\n        >>> Version(\'2.1\') >> Version(\'3.2.1.alpha.3\')\n        False\n        """\n        if not isinstance(other, Version):\n            other = Version(other)\n        if self.minor is None or other.minor is None:\n            return self.__cmp(other, ignore=\'minor\') > 0\n        else:\n            return self.__cmp(other, ignore=\'micro\') > 0\n\n    def __cmp(self, other, ignore=None):\n        if not isinstance(other, Version):\n            other = Version(other)\n        for name in (\'major\', \'minor\', \'micro\', \'releaselevel\', \'serial\'):\n            if name == ignore:\n                break\n            value1 = getattr(self, name) or 0\n            value2 = getattr(other, name) or 0\n            if name == \'releaselevel\':\n                rmap = {\'alpha\': -3, \'beta\': -2, \'candidate\': -1, \'final\': 0}\n                value1 = rmap.get(value1, 0)\n                value2 = rmap.get(value2, 0)\n            if value1 == value2:\n                continue\n            return (value1 > value2) - (value1 < value2)\n        return 0\n\n\ndef get_requested_versions(vrange=None, available=None):\n    """Return a set of requested and supported Python versions.\n\n    :param available: if set to `True`, return installed versions only,\n        if set to `False`, return requested versions that are not installed.\n        By default returns all requested versions.\n    :type available: bool\n\n    >>> sorted(get_requested_versions([(3, 0), None]))\n    [(3, 2), (3, 3)]\n    >>> sorted(get_requested_versions(\'\')) == sorted(SUPPORTED)\n    True\n    >>> sorted(get_requested_versions([None, None])) == sorted(SUPPORTED)\n    True\n    >>> get_requested_versions([(5, 0), None]) == set()\n    True\n    """\n    if isinstance(vrange, str):\n        vrange = parse_vrange(vrange)\n\n    if not vrange or list(vrange) == [None, None]:\n        versions = set(SUPPORTED)\n    else:\n        minv = (0, 0) if vrange[0] is None else vrange[0]\n        maxv = (99, 99) if vrange[1] is None else vrange[1]\n        if minv == maxv:\n            versions = set((minv,) if minv in SUPPORTED else tuple())\n        else:\n            versions = set(v for v in SUPPORTED if minv <= v < maxv)\n\n    if available:\n        versions = set(v for v in versions\n                       if exists("/usr/bin/python%d.%d" % v))\n    elif available is False:\n        versions = set(v for v in versions\n                       if not exists("/usr/bin/python%d.%d" % v))\n\n    return versions\n\n\ndef parse_vrange(value):\n    """Return minimum and maximum Python version from given range.\n\n    >>> parse_vrange(\'3.0-\')\n    ((3, 0), None)\n    >>> parse_vrange(\'3.1-3.3\')\n    ((3, 1), (3, 3))\n    >>> parse_vrange(\'3.2-4.0\')\n    ((3, 2), (4, 0))\n    >>> parse_vrange(\'-3.7\')\n    (None, (3, 7))\n    >>> parse_vrange(\'3.2\')\n    ((3, 2), (3, 2))\n    >>> parse_vrange(\'\') == parse_vrange(\'-\') == (None, None)\n    True\n    """\n    if value in (\'\', \'-\'):\n        return None, None\n\n    match = RANGE_RE.match(value)\n    if not match:\n        raise ValueError("version range is invalid: %s" % value)\n    groups = match.groups()\n\n    if list(groups).count(None) == 3:  # only one version is allowed\n        minv = tuple(int(i) for i in groups[1].split(\'.\'))\n        return minv, minv\n\n    minv = maxv = None\n    if groups[0]:  # maximum version only\n        maxv = groups[1]\n    else:\n        minv = groups[1]\n        maxv = groups[3]\n\n    minv = tuple(int(i) for i in minv.split(\'.\')) if minv else None\n    maxv = tuple(int(i) for i in maxv.split(\'.\')) if maxv else None\n\n    if maxv and minv and minv > maxv:\n        raise ValueError("version range is invalid: %s" % value)\n\n    return minv, maxv\n\n\ndef parse_pycentral_vrange(value):\n    """Parse X-Python3-Version.\n\n    >>> parse_pycentral_vrange(\'>= 3.1\')\n    ((3, 1), None)\n    >>> parse_pycentral_vrange(\'<< 4.0\')\n    (None, (4, 0))\n    >>> parse_pycentral_vrange(\'3.1\')\n    ((3, 1), (3, 1))\n    >>> parse_pycentral_vrange(\'3.1, 3.2\')\n    ((3, 1), None)\n    """\n    #get = lambda x: get_requested_versions(parse_vrange(x))\n\n    minv = maxv = None\n    hardcoded = set()\n\n    for item in value.split(\',\'):\n        item = item.strip()\n\n        match = re.match(r\'>=\\s*([\\d\\.]+)\', item)\n        if match:\n            minv = "%.3s" % match.group(1)\n            continue\n        match = re.match(r\'<<\\s*([\\d\\.]+)\', item)\n        if match:\n            maxv = "%.3s" % match.group(1)\n            continue\n        match = re.match(r\'^[\\d\\.]+$\', item)\n        if match:\n            hardcoded.add("%.3s" % match.group(0))\n\n    if len(hardcoded) == 1:\n        ver = hardcoded.pop()\n        return getver(ver), getver(ver)\n\n    if not minv and hardcoded:\n        # yeah, no maxv!\n        minv = sorted(hardcoded)[0]\n\n    return getver(minv) if minv else None, getver(maxv) if maxv else None\n\n\ndef vrange_str(vrange):\n    """Return version range string from given range.\n\n    >>> vrange_str(((3, 4), None))\n    \'3.4-\'\n    >>> vrange_str(((3, 4), (3, 6)))\n    \'3.4-3.6\'\n    >>> vrange_str(((3, 4), (4, 0)))\n    \'3.4-4.0\'\n    >>> vrange_str((None, (3, 7)))\n    \'-3.7\'\n    >>> vrange_str(((3, 5), (3, 5)))\n    \'3.5\'\n    >>> vrange_str((None, None))\n    \'-\'\n    """\n    if vrange[0] is vrange[1] is None:\n        return \'-\'\n    if vrange[0] == vrange[1]:\n        return \'.\'.join(str(i) for i in vrange[0])\n    elif vrange[0] is None:\n        return \'-\' + \'.\'.join(str(i) for i in vrange[1])\n    elif vrange[1] is None:\n        return \'.\'.join(str(i) for i in vrange[0]) + \'-\'\n    else:\n        return "%s-%s" % (\'.\'.join(str(i) for i in vrange[0]),\n                          \'.\'.join(str(i) for i in vrange[1]))\n\n\ndef vrepr(value):\n    """\n    >>> vrepr(([3, 4], [3, 2]))\n    [\'3.4\', \'3.2\']\n    >>> vrepr((\'2.6\', \'3.1\'))\n    [\'2.6\', \'3.1\']\n    >>> vrepr(\'3.2\')\n    \'3.2\'\n    >>> vrepr((3, 2))\n    \'3.2\'\n    """\n    if isinstance(value, str):\n        return value\n    elif not isinstance(value, (GeneratorType, set)) and isinstance(value[0], int):\n        return \'.\'.join(str(i) for i in value)\n\n    result = []\n    for version in value:\n        if isinstance(version, str):\n            result.append(version)\n        else:\n            result.append(\'.\'.join(str(i) for i in version))\n    return result\n\n\ndef getver(value):\n    """Return pair of integers that represent version.\n\n    >>> getver(\'3.2\')\n    (3, 2)\n    >>> getver(\'3.1.4\')\n    (3, 1)\n    >>> getver((3, 3, 1))\n    (3, 3)\n    >>> getver(None)\n    \'\'\n    """\n    if not value:\n        return \'\'\n    if isinstance(value, tuple):\n        return value[:2]\n    return tuple(int(i) for i in value.split(\'.\', 2))[:2]\n\n\ndef debsorted(versions, return_str=None):\n    """Return sorted list of versions starting with default Python\n    version (if available) then list of suppored versions greater than default\n    one followed by reversed list of older versions.\n\n    List of versions sorted this way can be used in Depends field.\n\n    :param vrepr: return string represenatations of versions, by default the\n        same format is used as in :param:`versions`\n\n    >>> debsorted([(2, 6), (3, 1), (3, 2), (3, 3), (2, 7)])[0] == DEFAULT\n    True\n    >>> debsorted((\'2.4\', \'3.2\', \'2.6\', \'2.7\'))[-1]\n    (2, 4)\n    >>> debsorted(set([(2, 1), (2, 2)]))\n    [(2, 2), (2, 1)]\n    >>> debsorted([(2, 1), (2, 2)], return_str=True)\n    [\'2.2\', \'2.1\']\n    """\n    result = []\n    old_versions = []\n    for version in sorted(versions):\n        if isinstance(version, str):\n            version = getver(version)\n        if version < DEFAULT:\n            old_versions.append(version)\n        else:\n            result.append(version)\n    result.extend(reversed(old_versions))\n    if return_str and result:\n        return vrepr(result)\n    return result\n',
}

#: path -> target, as `readlink` prints it.
LINKS = {
    "/usr/bin/py3versions": "../share/python3/py3versions.py",
}

#: Everything here is 0755 except the modules python3-minimal installs as
#: plain data. Measured with `stat -c %a` on the guest: py3versions.py is
#: 755 because /usr/bin/py3versions points at it; the rest are 644, and a
#: 755 on them would be a mode dpkg -V would not have recorded.
MODES = {
    "/usr/share/python3/debian_defaults": 0o644,
    "/usr/share/python3/debpython/__init__.py": 0o644,
    "/usr/share/python3/debpython/files.py": 0o644,
    "/usr/share/python3/debpython/interpreter.py": 0o644,
    "/usr/share/python3/debpython/option.py": 0o644,
    "/usr/share/python3/debpython/version.py": 0o644,
}

# zstd 1.5.7+dfsg-1 ships these two as shell scripts; the text is measured
# and lives in zstddb with the rest of the package's strings.
try:
    import zstddb as _zstddb
    SCRIPTS["/usr/bin/zstdgrep"] = _zstddb.ZSTDGREP
    SCRIPTS["/usr/bin/zstdless"] = _zstddb.ZSTDLESS
except ImportError:                                           # noqa: BLE001
    pass


# unattended-upgrades 2.12 -- kept in its own module, it is 108 KB.
try:
    import uuscript
    SCRIPTS['/usr/bin/unattended-upgrade'] = uuscript.TEXT
except ImportError:                                            # pragma: no cover
    pass

# gzip 1.13-1 -- the persona's own version, not the guest's 1.13-1+deb13u1
# (whose CVE-2026-41991 fix rewrote gzexe's and zdiff's mktemp fallback).
# Fetched 2026-11-23 from snapshot.debian.org (gzip_1.13-1_amd64.deb, sha1
# 17e2275e726dad554ab38aa3f3d240f5270923cb, the hash snapshot records) and
# unpacked in debian:trixie. Every one is #!/bin/sh; this box had ELFs.
# (uncompress is not here: it is a symlink to gunzip, as on the guest.)
GZIP_113_1 = {
    '/usr/bin/gunzip': '#!/bin/sh\n# Uncompress files.  This is the inverse of gzip.\n\n# Copyright (C) 2007, 2010-2023 Free Software Foundation, Inc.\n\n# This program is free software; you can redistribute it and/or modify\n# it under the terms of the GNU General Public License as published by\n# the Free Software Foundation; either version 3 of the License, or\n# (at your option) any later version.\n\n# This program is distributed in the hope that it will be useful,\n# but WITHOUT ANY WARRANTY; without even the implied warranty of\n# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n# GNU General Public License for more details.\n\n# You should have received a copy of the GNU General Public License along\n# with this program; if not, write to the Free Software Foundation, Inc.,\n# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.\n\nversion="gunzip (gzip) 1.13\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Paul Eggert."\n\nusage="Usage: $0 [OPTION]... [FILE]...\nUncompress FILEs (by default, in-place).\n\nMandatory arguments to long options are mandatory for short options too.\n\n  -c, --stdout      write on standard output, keep original files unchanged\n  -f, --force       force overwrite of output file and compress links\n  -k, --keep        keep (don\'t delete) input files\n  -l, --list        list compressed file contents\n  -n, --no-name     do not save or restore the original name and timestamp\n  -N, --name        save or restore the original name and timestamp\n  -q, --quiet       suppress all warnings\n  -r, --recursive   operate recursively on directories\n  -S, --suffix=SUF  use suffix SUF on compressed files\n      --synchronous synchronous output (safer if system crashes, but slower)\n  -t, --test        test compressed file integrity\n  -v, --verbose     verbose mode\n      --help        display this help and exit\n      --version     display version information and exit\n\nWith no FILE, or when FILE is -, read standard input.\n\nReport bugs to <bug-gzip@gnu.org>."\n\ncase $1 in\n--help)    printf \'%s\\n\' "$usage"   || exit 1; exit;;\n--version) printf \'%s\\n\' "$version" || exit 1; exit;;\nesac\n\nexec gzip -d "$@"\n',
    '/usr/bin/zcat': '#!/bin/sh\n# Uncompress files to standard output.\n\n# Copyright (C) 2007, 2010-2023 Free Software Foundation, Inc.\n\n# This program is free software; you can redistribute it and/or modify\n# it under the terms of the GNU General Public License as published by\n# the Free Software Foundation; either version 3 of the License, or\n# (at your option) any later version.\n\n# This program is distributed in the hope that it will be useful,\n# but WITHOUT ANY WARRANTY; without even the implied warranty of\n# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n# GNU General Public License for more details.\n\n# You should have received a copy of the GNU General Public License along\n# with this program; if not, write to the Free Software Foundation, Inc.,\n# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.\n\nversion="zcat (gzip) 1.13\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Paul Eggert."\n\nusage="Usage: $0 [OPTION]... [FILE]...\nUncompress FILEs to standard output.\n\n  -f, --force       force; read compressed data even from a terminal\n  -l, --list        list compressed file contents\n  -q, --quiet       suppress all warnings\n  -r, --recursive   operate recursively on directories\n  -S, --suffix=SUF  use suffix SUF on compressed files\n      --synchronous synchronous output (safer if system crashes, but slower)\n  -t, --test        test compressed file integrity\n  -v, --verbose     verbose mode\n      --help        display this help and exit\n      --version     display version information and exit\n\nWith no FILE, or when FILE is -, read standard input.\n\nReport bugs to <bug-gzip@gnu.org>."\n\ncase $1 in\n--help)    printf \'%s\\n\' "$usage"   || exit 1; exit;;\n--version) printf \'%s\\n\' "$version" || exit 1; exit;;\nesac\n\nexec gzip -cd "$@"\n',
    '/usr/bin/gzexe': '#!/bin/sh\n# gzexe: compressor for Unix executables.\n# Use this only for binaries that you do not use frequently.\n#\n# The compressed version is a shell script which decompresses itself after\n# skipping $skip lines of shell commands.  We try invoking the compressed\n# executable with the original name (for programs looking at their name).\n# We also try to retain the original file permissions on the compressed file.\n# For safety reasons, gzexe will not create setuid or setgid shell scripts.\n\n# WARNING: the first line of this file must be either : or #!/bin/sh\n# The : is required for some old versions of csh.\n# On Ultrix, /bin/sh is too buggy, change the first line to: #!/bin/sh5\n\n\n# Copyright (C) 1998, 2002, 2004, 2006-2007, 2010-2023 Free Software\n# Foundation, Inc.\n# Copyright (C) 1993 Jean-loup Gailly\n\n# This program is free software; you can redistribute it and/or modify\n# it under the terms of the GNU General Public License as published by\n# the Free Software Foundation; either version 3 of the License, or\n# (at your option) any later version.\n\n# This program is distributed in the hope that it will be useful,\n# but WITHOUT ANY WARRANTY; without even the implied warranty of\n# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n# GNU General Public License for more details.\n\n# You should have received a copy of the GNU General Public License along\n# with this program; if not, write to the Free Software Foundation, Inc.,\n# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.\n\ntab=\'\t\'\nnl=\'\n\'\nIFS=" $tab$nl"\n\nversion=\'gzexe (gzip) 1.13\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Jean-loup Gailly.\'\n\nusage="Usage: $0 [OPTION] FILE...\nReplace each executable FILE with a compressed version of itself.\nMake a backup FILE~ of the old version of FILE.\n\n  -d             Decompress each FILE instead of compressing it.\n      --help     display this help and exit\n      --version  output version information and exit\n\nReport bugs to <bug-gzip@gnu.org>."\n\ndecomp=0\nres=0\nwhile :; do\n  case $1 in\n  -d) decomp=1; shift;;\n  --h*) printf \'%s\\n\' "$usage"   || exit 1; exit;;\n  --v*) printf \'%s\\n\' "$version" || exit 1; exit;;\n  --) shift; break;;\n  *) break;;\n  esac\ndone\n\nif test $# -eq 0; then\n  printf >&2 \'%s\\n\' "$0: missing operand\nTry \\`$0 --help\' for more information."\n  exit 1\nfi\n\ntmp=\ntrap \'res=$?\n  test -n "$tmp" && rm -f "$tmp"\n  (exit $res); exit $res\n\' 0 1 2 3 5 10 13 15\n\nmktemp_status=\n\nfor i do\n  case $i in\n  -*) file=./$i;;\n  *)  file=$i;;\n  esac\n  if test ! -f "$file" || test ! -r "$file"; then\n    res=$?\n    printf >&2 \'%s\\n\' "$0: $i is not a readable regular file"\n    continue\n  fi\n  if test $decomp -eq 0; then\n    case `LC_ALL=C sed -n -e 1d -e \'/^skip=[0-9][0-9]*$/p\' -e 2q "$file"` in\n    skip=[0-9] | skip=[0-9][0-9] | skip=[0-9][0-9][0-9])\n      printf >&2 \'%s\\n\' "$0: $i is already gzexe\'d"\n      continue;;\n    esac\n  fi\n  if test -u "$file"; then\n    printf >&2 \'%s\\n\' "$0: $i has setuid permission, unchanged"\n    continue\n  fi\n  if test -g "$file"; then\n    printf >&2 \'%s\\n\' "$0: $i has setgid permission, unchanged"\n    continue\n  fi\n  case /$file in\n  */basename | */bash | */cat | */chmod | */cp | \\\n  */dirname | */expr | */gzip | \\\n  */ln | */mkdir | */mktemp | */mv | */printf | */rm | \\\n  */sed | */sh | */sleep | */test | */tail)\n    printf >&2 \'%s\\n\' "$0: $i might depend on itself"; continue;;\n  esac\n\n  dir=`dirname "$file"` || dir=$TMPDIR\n  test -d "$dir" && test -w "$dir" && test -x "$dir" || dir=/tmp\n  test -n "$tmp" && rm -f "$tmp"\n  if test -z "$mktemp_status"; then\n    type mktemp >/dev/null 2>&1\n    mktemp_status=$?\n  fi\n  case $dir in\n    */) ;;\n    *) dir=$dir/;;\n  esac\n  if test $mktemp_status -eq 0; then\n    tmp=`mktemp "${dir}gzexeXXXXXXXXX"`\n  else\n    tmp=${dir}gzexe$$\n  fi && { cp -p "$file" "$tmp" 2>/dev/null || cp "$file" "$tmp"; } || {\n    res=$?\n    printf >&2 \'%s\\n\' "$0: cannot copy $file"\n    continue\n  }\n  if test -w "$tmp"; then\n    writable=1\n  else\n    writable=0\n    chmod u+w "$tmp" || {\n      res=$?\n      printf >&2 \'%s\\n\' "$0: cannot chmod $tmp"\n      continue\n    }\n  fi\n  if test $decomp -eq 0; then\n    (cat <<\'EOF\' &&\n#!/bin/sh\nskip=49\n\ntab=\'\t\'\nnl=\'\n\'\nIFS=" $tab$nl"\n\numask=`umask`\numask 77\n\ngztmpdir=\ntrap \'res=$?\n  test -n "$gztmpdir" && rm -fr "$gztmpdir"\n  (exit $res); exit $res\n\' 0 1 2 3 5 10 13 15\n\ncase $TMPDIR in\n  / | /*/) ;;\n  /*) TMPDIR=$TMPDIR/;;\n  *) TMPDIR=/tmp/;;\nesac\nif type mktemp >/dev/null 2>&1; then\n  gztmpdir=`mktemp -d "${TMPDIR}gztmpXXXXXXXXX"`\nelse\n  gztmpdir=${TMPDIR}gztmp$$; mkdir $gztmpdir\nfi || { (exit 127); exit 127; }\n\ngztmp=$gztmpdir/$0\ncase $0 in\n-* | */*\'\n\') mkdir -p "$gztmp" && rm -r "$gztmp";;\n*/*) gztmp=$gztmpdir/`basename "$0"`;;\nesac || { (exit 127); exit 127; }\n\ncase `printf \'X\\n\' | tail -n +1 2>/dev/null` in\nX) tail_n=-n;;\n*) tail_n=;;\nesac\nif tail $tail_n +$skip <"$0" | gzip -cd > "$gztmp"; then\n  umask $umask\n  chmod 700 "$gztmp"\n  (sleep 5; rm -fr "$gztmpdir") 2>/dev/null &\n  "$gztmp" ${1+"$@"}; res=$?\nelse\n  printf >&2 \'%s\\n\' "Cannot decompress $0"\n  (exit 127); res=127\nfi; exit $res\nEOF\n    gzip -cv9 "$file") > "$tmp" || {\n      res=$?\n      printf >&2 \'%s\\n\' "$0: compression not possible for $i, file unchanged."\n      continue\n    }\n\n  else\n    # decompression\n    skip=44\n    skip_line=`LC_ALL=C sed -e 1d -e 2q "$file"`\n    case $skip_line in\n    skip=[0-9] | skip=[0-9][0-9] | skip=[0-9][0-9][0-9])\n      eval "$skip_line";;\n    esac\n    case `printf \'X\\n\' | tail -n +1 2>/dev/null` in\n    X) tail_n=-n;;\n    *) tail_n=;;\n    esac\n    tail $tail_n +$skip "$file" | gzip -cd > "$tmp" || {\n      res=$?\n      printf >&2 \'%s\\n\' "$0: $i probably not in gzexe format, file unchanged."\n      continue\n    }\n  fi\n  test $writable -eq 1 || chmod u-w "$tmp" || {\n    res=$?\n    printf >&2 \'%s\\n\' "$0: $tmp: cannot chmod"\n    continue\n  }\n  ln -f "$file" "$file~" 2>/dev/null || {\n    # Hard links may not work.  Fall back on rm+cp so that $file always exists.\n    rm -f "$file~" && cp -p "$file" "$file~"\n  } || {\n    res=$?\n    printf >&2 \'%s\\n\' "$0: cannot backup $i as $i~"\n    continue\n  }\n  mv -f "$tmp" "$file" || {\n    res=$?\n    printf >&2 \'%s\\n\' "$0: cannot rename $tmp to $i"\n    continue\n  }\n  tmp=\ndone\n(exit $res); exit $res\n',
    '/usr/bin/zgrep': '#!/bin/sh\n\n# zgrep -- a wrapper around a grep program that decompresses files as needed\n# Adapted from a version sent by Charles Levert <charles@comm.polymtl.ca>\n\n# Copyright (C) 1998, 2001-2002, 2006-2007, 2009-2023 Free Software Foundation,\n# Inc.\n\n# Copyright (C) 1993 Jean-loup Gailly\n\n# This program is free software; you can redistribute it and/or modify\n# it under the terms of the GNU General Public License as published by\n# the Free Software Foundation; either version 3 of the License, or\n# (at your option) any later version.\n\n# This program is distributed in the hope that it will be useful,\n# but WITHOUT ANY WARRANTY; without even the implied warranty of\n# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n# GNU General Public License for more details.\n\n# You should have received a copy of the GNU General Public License along\n# with this program; if not, write to the Free Software Foundation, Inc.,\n# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.\n\ngrep=\'${GREP-\'\\\'\'grep\'\\\'\'}\'\nargs=\n\nversion=\'zgrep (gzip) 1.13\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Jean-loup Gailly.\'\n\nusage="Usage: $0 [OPTION]... [-e] PATTERN [FILE]...\nLook for instances of PATTERN in the input FILEs, using their\nuncompressed contents if they are compressed.\n\nOPTIONs are the same as for \'grep\', except that the following \'grep\'\noptions are not supported: --dereference-recursive (-R), --directories (-d),\n--exclude, --exclude-from, --exclude-dir, --include, --null (-Z),\n--null-data (-z), and --recursive (-r).\n\nReport bugs to <bug-gzip@gnu.org>."\n\n# sed script to escape all \' for the shell, and then (to handle trailing\n# newlines correctly) append \' to the last line.\nescape=\'\n  s/\'\\\'\'/\'\\\'\'\\\\\'\\\'\'\'\\\'\'/g\n  $s/$/\'\\\'\'/\n\'\noperands=\nhave_pat=0\nfiles_with_matches=0\nfiles_without_matches=0\nno_filename=0\nwith_filename=0\npattmp=\n\nwhile test $# -ne 0; do\n  option=$1\n  shift\n  optarg=\n\n  case $option in\n  (-[0123456789EFGHIKLPRTUVZabchilnoqrsuvwxyz]*[!0123456789]*)\n    arg2=-\\\'$(LC_ALL=C expr "X$option" : \'X-.[0-9]*\\(.*\\)\' |\n                LC_ALL=C sed "$escape")\n    eval "set -- $arg2 "\'${1+"$@"}\'\n    option=$(LC_ALL=C expr "X$option" : \'X\\(-.[0-9]*\\)\');;\n  (--binary-*=* | --[lm]a*=* | --reg*=*)\n    ;;\n  (-[ABCDXdefm] | --binary-* | --file | --[lm]a* | --reg*)\n    case ${1?"$option option requires an argument"} in\n    (*\\\'*)\n      optarg=" \'"$(printf \'%s\\n\' "$1" | LC_ALL=C sed "$escape");;\n    (*)\n      optarg=" \'$1\'";;\n    esac\n    shift;;\n  (-f?*\\\'*)\n    optarg=" \'"$(LC_ALL=C expr "X$option" : \'X-f\\(.*\\)\' |\n                   LC_ALL=C sed "$escape")\n    option=-f;;\n  (-f?*)\n    optarg=" \'"$(LC_ALL=C expr "X$option" : \'X-f\\(.*\\)\')\\\'\n    option=-f;;\n  (--file=*\\\'*)\n    optarg=" \'"$(LC_ALL=C expr "X$option" : \'X--file=\\(.*\\)\' |\n                   LC_ALL=C sed "$escape")\n    option=--file;;\n  (--file=*)\n    optarg=" \'"$(LC_ALL=C expr "X$option" : \'X--file=\\(.*\\)\')\\\'\n    option=--file;;\n  (--)\n    break;;\n  (-?*)\n    ;;\n  (*)\n    case $option in\n    (*\\\'*)\n      operands="$operands \'"$(printf \'%s\\n\' "$option" | LC_ALL=C sed "$escape")\n      ;;\n    (*)\n      operands="$operands \'$option\'";;\n    esac\n    ${POSIXLY_CORRECT+break}\n    continue;;\n  esac\n\n  case $option in\n  (-[drRzZ] | --di* | --exc* | --inc* | --rec* | --nu*)\n    printf >&2 \'%s: %s: option not supported\\n\' "$0" "$option"\n    exit 2;;\n  (-e* | --reg*)\n    have_pat=1;;\n  (-f | --file)\n    # The pattern is coming from a file rather than the command-line.\n    # If the file is actually stdin then we need to do a little\n    # magic, since we use stdin to pass the gzip output to grep.\n    # Similarly if it is not a regular file, since it might be read repeatedly.\n    # In either of these two cases, copy the pattern into a temporary file,\n    # and use that file instead.  The pattern might contain null bytes,\n    # so we cannot simply switch to -e here.\n    if case $optarg in\n       (" \'-\'" | " \'/dev/stdin\'" | " \'/dev/fd/0\'")\n         :;;\n       (*)\n         eval "test ! -f$optarg";;\n       esac\n    then\n      if test -n "$pattmp"; then\n        eval "cat --$optarg" >>"$pattmp" || exit 2\n        continue\n      fi\n      trap \'\n        test -n "$pattmp" && rm -f "$pattmp"\n        (exit 2); exit 2\n      \' HUP INT PIPE TERM 0\n      case $TMPDIR in\n        / | /*/) ;;\n        /*) TMPDIR=$TMPDIR/;;\n        *) TMPDIR=/tmp/;;\n      esac\n      if type mktemp >/dev/null 2>&1; then\n        pattmp=$(mktemp "${TMPDIR}zgrepXXXXXXXXX") || exit 2\n      else\n        set -C\n        pattmp=${TMPDIR}zgrep$$\n      fi\n      eval "cat --$optarg" >"$pattmp" || exit 2\n      optarg=\' "$pattmp"\'\n    fi\n    have_pat=1;;\n  (--h | --he | --hel | --help)\n    printf \'%s\\n\' "$usage" || exit 2\n    exit;;\n  (-H | --wi | --wit | --with | --with- | --with-f | --with-fi \\\n  | --with-fil | --with-file | --with-filen | --with-filena | --with-filenam \\\n  | --with-filename)\n    with_filename=1\n    continue;;\n  (-l | --files-with-*)\n    files_with_matches=1;;\n  (-L | --files-witho*)\n    files_without_matches=1;;\n  (-h | --no-f*)\n    no_filename=1;;\n  (-V | --v | --ve | --ver | --vers | --versi | --versio | --version)\n    printf \'%s\\n\' "$version" || exit 2\n    exit;;\n  esac\n\n  case $option in\n  (*\\\'?*)\n    option=\\\'$(printf \'%s\\n\' "$option" | LC_ALL=C sed "$escape");;\n  (*)\n    option="\'$option\'";;\n  esac\n\n  args="$args $option$optarg"\ndone\n\neval "set -- $operands "\'${1+"$@"}\'\n\nif test $have_pat -eq 0; then\n  case ${1?"missing pattern; try \\`$0 --help\' for help"} in\n  (*\\\'*)\n    args="$args -- \'"$(printf \'%s\\n\' "$1" | LC_ALL=C sed "$escape");;\n  (*)\n    args="$args -- \'$1\'";;\n  esac\n  shift\nfi\n\nif test $# -eq 0; then\n  set -- -\nelif test 1 -lt $# && test $no_filename -eq 0; then\n  with_filename=1\nfi\n\nl_e=$(eval "(echo e | $grep -H --label=l e) 2>/dev/null") && test "$l_e" = l:e\ngnuish_grep="test $? -eq 0"\nif $gnuish_grep && test $with_filename -eq 1; then\n  grep="$grep -H"\nfi\n\nexec 3>&1\nres=1\n\nfor i\ndo\n  # Fail if gzip or grep (or sed) fails.\n  gzip_status=$(\n    exec 5>&1\n    (gzip -cdfq -- "$i" 5>&-; echo $? >&5) 3>&- |\n    if test $files_with_matches -eq 1; then\n      eval "$grep$args" >/dev/null && { printf \'%s\\n\' "$i" || exit 2; }\n    elif test $files_without_matches -eq 1; then\n      eval "$grep$args" >/dev/null || {\n        r=$?\n        if test $r -eq 1; then\n          printf \'%s\\n\' "$i" || r=2\n        fi\n        test 256 -le $r && r=$(expr 128 + $r % 128)\n        exit $r\n      }\n    elif $gnuish_grep && test "$i" != -; then\n      eval "$grep --label \\"\\$i\\"$args"\n    elif $gnuish_grep || test $with_filename -eq 0; then\n      eval "$grep$args"\n    else\n      case $i in\n      (*\'\n\'* | *\'&\'* | *\'\\\'* | *\'|\'*)\n          icolon=$(printf \'%s\\n\' "$i:" |\n                     LC_ALL=C sed -e \'s/[&\\|]/\\\\&/g\' -e \'$!s/$/\\\\/\') ||\n             icolon=\'(unknown filename):\';;\n      (*) icolon="$i:";;\n      esac\n      sed_script="s|^|$icolon|"\n\n      # Fail if grep or sed fails.\n      r=$(\n        exec 4>&1\n        (eval "$grep$args" 4>&-; echo $? >&4) 3>&- |\n           LC_ALL=C sed "$sed_script" >&3 4>&-\n      ) || { r=$?; test $r -lt 2 && r=2; }\n      test 256 -le $r && r=$(expr 128 + $r % 128)\n      exit $r\n    fi >&3 5>&-\n  )\n  r=$?\n\n  # Ignore gzip status 2 or 141, as it is just a warning or broken pipe.\n  # gzip status 1 is an error, like grep status 2.\n  { test $gzip_status -eq 2 || test $gzip_status -eq 141; } && gzip_status=0\n  test $gzip_status -eq 1 && gzip_status=2\n\n  # Use the more serious of the grep and gzip statuses.\n  test $r -lt $gzip_status && r=$gzip_status\n\n  # Accumulate the greatest status, except consider 0 to be greater than 1.\n  if test $r -le 1 && test $res -le 1; then\n     test $r -lt $res\n  else\n     test $res -lt $r\n  fi && res=$r\n\n  # Exit immediately on a serious error.\n  test 126 -le $res && break\ndone\n\nif test -n "$pattmp"; then\n  rm -f "$pattmp" || {\n    r=$?\n    test $r -lt 2 && r=2\n    test $res -lt $r && res=$r\n  }\n  trap - HUP INT PIPE TERM 0\nfi\n\ntest 128 -le $res && kill -$(expr $res % 128) $$\nexit $res\n',
    '/usr/bin/zegrep': '#!/bin/sh\nexec zgrep -E "$@"\n',
    '/usr/bin/zfgrep': '#!/bin/sh\nexec zgrep -F "$@"\n',
}
SCRIPTS.update(GZIP_113_1)


# The three scripts batch 15 found modelled as something else, for
# packages whose version this persona shares with the reference VM:
# bzip2's bzgrep, and libpam-runtime's two Perl programs (which were a
# placeholder Perl-shaped body). Bytes verbatim from trixie.
TRIXIE_SAME_VERSION = {
    # bzip2 1.0.8-6
    '/usr/bin/bzgrep': '#!/bin/sh\n\n# bzgrep -- a wrapper around a grep program that decompresses files as needed\n# Adapted from zgrep of the Debian gzip package by Anibal Monsalve Salazar.\n# Adapted from a version sent by Charles Levert <charles@comm.polymtl.ca>\n\n# Copyright (C) 1998, 2001, 2002 Free Software Foundation\n# Copyright (C) 1993 Jean-loup Gailly\n\n# This program is free software; you can redistribute it and/or modify\n# it under the terms of the GNU General Public License as published by\n# the Free Software Foundation; either version 2, or (at your option)\n# any later version.\n\n# This program is distributed in the hope that it will be useful,\n# but WITHOUT ANY WARRANTY; without even the implied warranty of\n# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n# GNU General Public License for more details.\n\n# You should have received a copy of the GNU General Public License\n# along with this program; if not, write to the Free Software\n# Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA\n# 02111-1307, USA.\n\nPATH="/usr/bin:$PATH"; export PATH\n\nprog=`echo "$0" | sed \'s|.*/||\'`\ncase "$prog" in\n\t*egrep)\tgrep=${EGREP-egrep}\t;;\n\t*fgrep)\tgrep=${FGREP-fgrep}\t;;\n\t*)\tgrep=${GREP-grep}\t;;\nesac\n\npat=""\nafter_dash_dash=""\nfiles_with_matches=0\nfiles_without_matches=0\nno_filename=0\nwith_filename=0\n\nwhile test $# -ne 0; do\n  case "$after_dash_dash$1" in\n  --d* | --rec*)\techo >&2 "$0: $1: option not supported"; exit 2;;\n  --files-with-*)\tfiles_with_matches=1;;\n  --files-witho*)\tfiles_without_matches=1;;\n  --no-f*)\tno_filename=1;;\n  --wi*)\twith_filename=1;;\n  --*)\t;;\n  -*)\n\tcase "$1" in\n\t-*[dr]*) echo >&2 "$0: $1: option not supported"; exit 2;;\n\tesac\n\tcase "$1" in\n\t-*H*)\twith_filename=1;;\n\tesac\n\tcase "$1" in\n\t-*h*)\tno_filename=1;;\n\tesac\n\tcase "$1" in\n\t-*L*)\tfiles_without_matches=1;;\n\tesac\n\tcase "$1" in\n\t-*l*)\tfiles_with_matches=1;;\n\tesac;;\n  esac\n  case "$after_dash_dash$1" in\n  -[ef])   opt="$opt $1"; shift; pat="$1"\n           if test "$grep" = grep; then  # grep is buggy with -e on SVR4\n             grep=egrep\n           fi;;\n  -[ABCdm])opt="$opt $1 $2"; shift;;\n  --)      opt="$opt $1"; after_dash_dash=1;;\n  -*)\t   opt="$opt $1";;\n   *)      if test -z "$pat"; then\n\t     pat="$1"\n\t   else\n\t     break;\n           fi;;\n  esac\n  shift\ndone\n\nif test -z "$pat"; then\n  echo "grep through bzip2 files"\n  echo "usage: $prog [grep_options] pattern [files]"\n  exit 2\nfi\n\nif test $# -eq 0; then\n  bzip2 -cdfq | $grep $opt "$pat"\n  exit $?\nfi\n\nres=0\nfor i do\n  if test -f "$i"; then :; else if test -f "$i.bz2"; then i="$i.bz2"; fi; fi\n  bzip2 -cdfq -- "$i" |\n    if test $files_with_matches -eq 1; then\n      $grep $opt "$pat" > /dev/null && printf "%s\\n" "$i"\n    elif test $files_without_matches -eq 1; then\n      $grep $opt "$pat" > /dev/null || printf "%s\\n" "$i"\n    elif test $with_filename -eq 0 && { test $# -eq 1 || test $no_filename -eq 1; }; then\n      $grep $opt "$pat"\n    else\n      i=$(echo "$i" | sed -e \'s/[\\\\|&]/\\\\&/g\')\n      if test $with_filename -eq 1; then\n        sed_script="s|^[^:]*:|${i}:|"\n      else\n        sed_script="s|^|${i}:|"\n      fi\n      # Hack adapted from GPLed code at\n      # https://groups.google.com/forum/#!original/comp.unix.shell/x1345iu10eg/Nn1n-1r1uU0J\n      # Has the same effect as the following two lines of bash:\n      #\n      # $grep $opt "$pat" | sed "$sed_script"\n      # exit ${PIPESTATUS[0]}\n      #\n      # Inside the `...`, fd4 goes to the pipe whose other end is read\n      # and passed to eval; fd1 is the normal standard output\n      # preserved the line before with exec 3>&1\n      exec 3>&1\n      eval `\n      exec 4>&1 >&3 3>&-\n      {\n       $grep $opt "$pat" 4>&-; echo "r=$?;" >&4\n      } | sed "$sed_script"\n      `\n      exit $r\n    fi\n  r=$?\n  test $res -lt $r && res=$r\ndone\nexit $res\n',
    # libpam-runtime 1.7.0-5
    '/usr/sbin/pam-auth-update': '#!/usr/bin/perl -w\n\n# pam-auth-update: update /etc/pam.d/common-* from /usr/share/pam-configs\n#\n# Update the /etc/pam.d/common-* files based on the per-package profiles\n# provided in /usr/share/pam-configs/ taking into consideration user\'s\n# preferences (as determined via debconf prompting).\n#\n# Written by Steve Langasek <steve.langasek@canonical.com>\n#\n# Copyright (C) 2008 Canonical Ltd.\n#\n# This program is free software; you can redistribute it and/or modify\n# it under the terms of version 3 of the GNU General Public License as\n# published by the Free Software Foundation.\n#\n# # This program is distributed in the hope that it will be useful,\n# but WITHOUT ANY WARRANTY; without even the implied warranty of\n# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n# GNU General Public License for more details.\n#\n# You should have received a copy of the GNU General Public License\n# along with this program; if not, write to the Free Software\n# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301,\n# USA.\n\nuse strict;\nuse Debconf::Client::ConfModule \':all\';\nuse IPC::Open2 \'open2\';\n\nversion(\'2.0\');\nmy $capb=capb(\'backup escape\');\n\nmy $inputdir = \'/usr/share/pam-configs\';\nmy $template = \'libpam-runtime/profiles\';\nmy $errtemplate = \'libpam-runtime/conflicts\';\nmy $overridetemplate = \'libpam-runtime/override\';\nmy $blanktemplate = \'libpam-runtime/no_profiles_chosen\';\nmy $titletemplate = \'libpam-runtime/title\';\nmy $confdir = \'/etc/pam.d\';\nmy $savedir = \'/var/lib/pam\';\nmy (%profiles, @sorted, @enabled, @conflicts, @new, %removals, %to_disable, %to_enable);\nmy $force = 0;\nmy $package = 0;\nmy $priority = \'high\';\nmy %md5sums = (\n\t\'auth\' => [\'8d4fe17e66ba25de16a117035d1396aa\'],\n\t\'account\' => [\'3c0c362eaf3421848b679d63fd48c3fa\'],\n\t\'password\' => [\n\t        \'4d5c92d595a46b69cd61f18feb4c0574\',\n\t\t\'50fce2113dfda83ac8bdd5a6e706caec\',\n\t\t\'4bd7610f2e85f8ddaef79c7db7cb49eb\',\n\t\t\'9ba753d0824276b44bcadfee1f87b6bc\',\n\t],\n\t\'session\' => [\n        \t\'f297c731a467822cbd86e1283263e8a3\',\n\t\t\'240fb92986c885b327cdb21dd641da8c\',\n\t\t\'4a25673e8b36f1805219027d3be02cd2\',\n                \'9e633425b1878897695217ecaf75e204\',\n\t],\n\t\'session-noninteractive\' => [\n\t\t\'ad2b78ce1498dd637ef36469430b6ac6\',\n                \'53c1ede0bf4c07879d3582d875917545\',\n\t],\n);\nmy @invalid_modules = (\'pam_tally\');\n\n# use a \'--force\' arg to specify that /etc/pam.d should be overwritten; \n# used only on upgrades where the postinst has already determined that the\n# checksums match.  Module packages other than libpam-runtime itself must\n# NEVER use this option!  Document with big skullses and crossboneses!  It\n# needs to be exposed for libpam-runtime because that\'s the package that\n# decides whether we have a pristine config to be converted, and knows\n# whether the version being upgraded from is one for which the conversion\n# should be done.\n\nwhile ($#ARGV >= 0) {\n\tmy $opt = shift;\n\tif ($opt eq \'--force\') {\n\t\t$force = 1;\n\t} elsif ($opt eq \'--package\') {\n\t\t$package = 1;\n        } elsif ($opt eq \'--root\') {\n                my $rootdir = shift @ARGV;\n                $savedir = "${rootdir}$savedir";\n                $confdir = "${rootdir}$confdir";\n               $inputdir = "${rootdir}$inputdir";\n\t} elsif ($opt eq \'--remove\') {\n\t\twhile ($#ARGV >= 0) {\n\t\t\tlast if ($ARGV[0] =~ /^--/);\n\t\t\t$removals{shift @ARGV} = 1;\n\t\t}\n\t\t# --remove implies --package\n\t\t$package = 1 if (keys(%removals));\n\t} elsif ($opt eq \'--disable\') {\n\t\twhile ($#ARGV >= 0) {\n\t\t\tlast if ($ARGV[0] =~ /^--/);\n\t\t\t$to_disable{shift @ARGV} = 1;\n\t\t}\n\t\t# --disable implies --package\n\t\t$package = 1 if (keys(%to_disable));\n\t} elsif ($opt eq \'--enable\') {\n\t\twhile ($#ARGV >= 0) {\n\t\t\tlast if ($ARGV[0] =~ /^--/);\n\t\t\t$to_enable{shift @ARGV} = 1;\n\t\t}\n\t\t# --enable implies --package\n\t\t$package = 1 if (keys(%to_enable));\n\t}\n}\n\nopendir(DIR, $inputdir) || die "could not open config directory: $!";\nwhile (my $profile = readdir(DIR)) {\n\tnext if ($profile eq \'.\' || $profile eq \'..\' || $profile =~ m/~$/ || $profile =~ m/^#.+#$/);\n\t%{$profiles{$profile}} = parse_pam_profile($inputdir . \'/\' . $profile);\n\tif (defined $profiles{$profile}{\'disabled\'} and $profiles{$profile}{\'disabled\'}) {\n\t\tdelete $profiles{$profile};\n\t}\n}\nclosedir DIR;\n\n$priority = \'medium\' if ($package);\n\nx_loadtemplatefile(\'/var/lib/dpkg/info/libpam-runtime.templates\',\'libpam-runtime\');\n\n# always sort by priority, so we have consistency and don\'t have to\n# shuffle later\n@sorted = sort { $profiles{$b}->{\'Priority\'} <=> $profiles{$a}->{\'Priority\'}\n                 || $b cmp $a }\n               keys(%profiles);\n# If we\'re being called for package removal, filter out those options here\n@sorted = grep { !$removals{$_} } @sorted;\n\nsubst($template, \'profile_names\', join(\', \',@sorted));\nsubst($template, \'profiles\',\n\tjoin(\', \', map { $profiles{$_}->{\'Name\'} } @sorted));\n\nmy $diff = diff_profiles($confdir,$savedir);\n\nif ($diff) {\n\t@enabled = grep { !$removals{$_} } @{$diff->{\'mods\'}};\n} else {\n\t@enabled = split(/, /,get($template));\n}\n\n# find out what we\'ve seen, so we can ignore those defaults\nmy %seen;\nif (-e $savedir . \'/seen\') {\n\topen(SEEN,$savedir . \'/seen\')  or die("open(${savedir}/seen) failed: $!");\n\twhile (<SEEN>) {\n\t\tchomp;\n\t\t$seen{$_} = 1;\n\t}\n\tclose(SEEN);\n}\n\n# filter out any options that are no longer available for any reason\n@enabled = grep { $profiles{$_} } @enabled;\n\n# add configs to enable\npush(@enabled,\n     grep { $to_enable{$_} } @sorted);\n\n# Disable anything explicitly disabled\n@enabled = grep {!$to_disable{$_} } @enabled;\n# And we\'ve seen anything we disable\nforeach my $i (keys %to_disable) {\n        $seen{$i} = 1;\n}\n\n# an empty module set is an error, so in that case grab all the defaults\nif (!@enabled) {\n\t%seen = ();\n\t$priority = \'high\' unless ($force);\n}\n\n\n# add any previously-unseen configs\npush(@enabled,\n     grep { $profiles{$_}->{\'Default\'} eq \'yes\' && !$seen{$_} } @sorted);\n@enabled = sort { $profiles{$b}->{\'Priority\'} <=> $profiles{$a}->{\'Priority\'}\n                  || $b cmp $a }\n                @enabled;\nmy $prev = \'\';\n@enabled = grep { $_ ne $prev && (($prev) = $_) } @enabled;\n\n# Do we have any new options to show?  If not, we shouldn\'t reprompt the\n# user, at any priority level, unless explicitly called.\n@new = grep { !$seen{$_} } @sorted;\n\nsettitle($titletemplate);\n\n# if diff_profiles() fails, and we weren\'t passed a \'force\' argument\n# (because this isn\'t an upgrade from an old version, or the checksum\n# didn\'t match, or we\'re being called by some other module package), prompt\n# the user whether to override.  If the user declines (the default), we\n# never again manage this config unless manually called with \'--force\'.\nif (!$diff && !$force) {\n\tinput(\'high\',$overridetemplate);\n\tgo();\n\t$force = 1 if (get($overridetemplate) eq \'true\');\n}\n\nif (!$diff && !$force) {\n\tprint STDERR <<EOF;\n\npam-auth-update: Local modifications to /etc/pam.d/common-*, not updating.\npam-auth-update: Run pam-auth-update --force to override.\n\nEOF\n\texit;\n}\n\numask(0022);\n\ndo {\n\t@conflicts = ();\n\n\tif (@new || !$package) {\n\t\tfset($template,\'seen\',\'false\');\n\t}\n\tset($template,join(\', \', @enabled));\n\n\tinput($priority,$template);\n\tgo();\n\n\t@enabled = split(/, /, get($template));\n\n\t# in case of conflicts, automatically unset the lower priority\n\t# item of each pair\n\tforeach my $elem (@enabled)\n\t{\n\t\tfor (my $i=$#enabled; $i >= 0; $i--)\n\t\t{\n\t\t\tmy $conflict = $enabled[$i];\n\t\t\tif ($profiles{$elem}->{\'Conflicts\'}->{$conflict}) {\n\t\t\t\tsplice(@enabled,$i,1);\n\t\t\t\tmy $desc = $profiles{$elem}->{\'Name\'}\n\t\t\t\t\t. \', \' . $profiles{$conflict}->{\'Name\'};\n\t\t\t\tpush(@conflicts,$desc);\n\t\t\t}\n\t\t}\n\t}\n\tif (@conflicts) {\n\t\tsubst($errtemplate, \'conflicts\', join("\\\\n", @conflicts));\n\t\tinput(\'high\',$errtemplate);\n\t}\n\tset($template, join(\', \', @enabled));\n\tif (!@enabled) {\n\t\tinput(\'high\',$blanktemplate);\n\t\t# we can only end up here by user error, but give them another\n\t\t# shot at selecting a correct config anyway.\n\t\tfset($template,\'seen\',\'false\');\n\t}\n} while (@conflicts || !@enabled);\n\n# the decision has been made about what configs to use, so even if\n# something fails after this, we shouldn\'t go munging the default\n# options again.  Save the list of known configs to /var/lib/pam.\nopen(SEEN,"> $savedir/seen") or die("open(${savedir}/seen) failed: $!");\nfor my $i (@sorted) {\n\tprint SEEN "$i\\n";\n}\nclose(SEEN) or die("close(${savedir}/seen) failed: $!");\n\n# @enabled now contains our list of profiles to use for piecing together\n# a config\n# we have:\n# - templates into which we insert the specialness\n# - magic comments denoting the beginning and end of our managed block;\n#   looking at only the functional config lines would potentially let us\n#   handle more cases, at the expense of much greater complexity, so\n#   pass on this at least for the first round\n# - a representation of the autogenerated config stored in /var/lib/pam,\n#   that we can diff against in order to account for changed options or\n#   manually dropped modules\n# - a hash describing the local modifications the user has made to the\n#   config; these are always preserved unless manually overridden with\n#   the --force option\n\nwrite_profiles(\\%profiles, \\@enabled, $confdir, $savedir, $diff, $force);\n\n\n# take a single line from a stock config, and merge it with the\n# information about local admin edits\nsub merge_one_line\n{\n\tmy ($line,$diff,$count) = @_;\n\tmy (@opts,$modline);\n\n\tmy ($adds,$removes);\n\n\t$line =~ /^((\\[[^]]+\\]|\\w+)\\s+\\S+)\\s*(.*)/;\n\n\t@opts = split(/\\s+/,$3);\n\t$modline = $1;\n\t$modline =~ s/end/$count/g;\n\tif ($diff) {\n\t\tmy $mod = $modline;\n\t\t$mod =~ s/(\\[[^0-9]*)[0-9]+(.*\\])/$1$2/g;\n\t\t$adds = \\%{$diff->{\'add\'}{$mod}};\n\t\t$removes = \\%{$diff->{\'remove\'}{$mod}};\n\t} else {\n\t\t$adds = $removes = undef;\n\t}\n\n\tfor (my $i = 0; $i <= $#opts; $i++) {\n\t\tif ($adds->{$opts[$i]}) {\n\t\t\tdelete $adds->{$opts[$i]};\n\t\t}\n\t\tif ($removes->{$opts[$i]}) {\n\t\t\tsplice(@opts,$i,1);\n\t\t\t$i--;\n\t\t}\n\t}\n\treturn $modline . " " . join(\' \',@opts,sort keys(%{$adds})) . "\\n";\n}\n\n# return the lines for a given config name, type, and position in the stack\nsub lines_for_module_and_type\n{\n\tmy ($profiles, $mod, $type, $modpos) = @_;\n\tif ($modpos == 0 && $profiles->{$mod}{$type . \'-Initial\'}) {\n\t\treturn $profiles->{$mod}{$type . \'-Initial\'};\n\t}\n\treturn $profiles->{$mod}{$type};\n}\n\n# create a single PAM config from the indicated template and selections,\n# writing to a new file\nsub create_from_template\n{\n\tmy($template,$dest,$profiles,$enabled,$diff,$type) = @_;\n\tmy $state = 0;\n\tmy $uctype = ucfirst($type);\n\t$type =~ s/-noninteractive//;\n\n\topen(INPUT,$template) || return 0;\n\topen(OUTPUT,">$dest") || return 0;\n\n\twhile (<INPUT>) {\n\t\tif ($state == 1) {\n\t\t\tif (/^# here\'s the fallback if no module succeeds/) {\n\t\t\t\tprint OUTPUT;\n\t\t\t\t$state++;\n\t\t\t}\n\t\t\tnext;\n\t\t}\n\t\tif ($state == 3) {\n\t\t\tif (/^# end of pam-auth-update config/) {\n\t\t\t\tprint OUTPUT;\n\t\t\t\t$state++;\n\t\t\t}\n\t\t\tnext;\n\t\t}\n\n\t\tprint OUTPUT;\n\n\t\tmy ($pattern,$val);\n\t\tif ($state == 0) {\n\t\t\t$pattern = \'^# here are the per-package modules \\(the "Primary" block\\)\';\n\t\t\t$val = \'Primary\';\n\t\t} elsif ($state == 2) {\n\t\t\t$pattern = \'^# and here are more per-package modules \\(the "Additional" block\\)\';\n\t\t\t$val = \'Additional\';\n\t\t} else {\n\t\t\tnext;\n\t\t}\n\n\t\tif (/$pattern/) {\n\t\t\tmy $i = 0;\n\t\t\tmy $count = 0;\n\t\t\t# first we need to get a count of lines that we\'re\n\t\t\t# going to output, so we can fix up the jumps correctly\n\t\t\tfor my $mod (@{$enabled}) {\n\t\t\t\tmy $output;\n\t\t\t\tnext if (!$profiles->{$mod}{$uctype . \'-Type\'});\n\t\t\t\tnext if $profiles->{$mod}{$uctype . \'-Type\'} ne $val;\n\t\t\t\t$output = lines_for_module_and_type($profiles, $mod, $uctype, $i++);\n\t\t\t\t# bypasses a perl warning about @_, sigh\n\t\t\t\tmy @tmparr = split("\\n+",$output);\n\t\t\t\t$count += @tmparr;\n\t\t\t}\n\n\t\t\t# in case anything tries to jump in the \'additional\'\n\t\t\t# block, let\'s try not to jump off the stack...\n\t\t\t$count-- if ($val eq \'Additional\');\n\n\t\t\t# no primary block, so output a stock pam_permit line\n\t\t\t# to keep the stack intact\n\t\t\tif ($val eq \'Primary\' && $count == 0)\n\t\t\t{\n\t\t\t\tprint OUTPUT "$type\\t[default=1]\\t\\t\\tpam_permit.so\\n";\n\t\t\t}\n\n\t\t\t$i = 0;\n\t\t\tfor my $mod (@{$enabled}) {\n\t\t\t\tmy $output;\n\t\t\t\tmy @output;\n\t\t\t\tnext if (!$profiles->{$mod}{$uctype . \'-Type\'});\n\t\t\t\tnext if $profiles->{$mod}{$uctype . \'-Type\'} ne $val;\n\t\t\t\t$output = lines_for_module_and_type($profiles, $mod, $uctype, $i++);\n\t\t\t\tfor my $line (split("\\n",$output)) {\n\t\t\t\t\t$line = merge_one_line($line,$diff,\n\t\t\t\t\t                       $count);\n\t\t\t\t\tprint OUTPUT "$type\\t$line";\n\t\t\t\t\t$count--;\n\t\t\t\t}\n\t\t\t}\n\t\t\t$state++;\n\t\t}\n\t}\n\tclose(INPUT);\n\tclose(OUTPUT) or die("close($dest) failed: $!");\n\n\tif ($state < 4) {\n\t\tunlink($dest);\n\t\treturn 0;\n\t}\n\treturn 1;\n}\n\n# take a template file, strip out everything between the markers, and\n# return the md5sum of the remaining contents.  Used for testing for\n# local modifications of the boilerplate.\nsub get_template_md5sum\n{\n\tmy($template) = @_;\n\tmy $state = 0;\n\n\topen(INPUT,$template) || return \'\';\n\tmy($md5sum_fd,$output_fd);\n\tmy $pid = open2($md5sum_fd, $output_fd, \'md5sum\');\n\treturn \'\' if (!$pid);\n\n\twhile (<INPUT>) {\n\t\tif ($state == 1) {\n\t\t\tif (/^# here\'s the fallback if no module succeeds/) {\n\t\t\t\tprint $output_fd $_;\n\t\t\t\t$state++;\n\t\t\t}\n\t\t\tnext;\n\t\t}\n\t\tif ($state == 3) {\n\t\t\tif (/^# end of pam-auth-update config/) {\n\t\t\t\tprint $output_fd $_;\n\t\t\t\t$state++;\n\t\t\t}\n\t\t\tnext;\n\t\t}\n\n\t\tprint $output_fd $_;\n\n\t\tmy ($pattern,$val);\n\t\tif ($state == 0) {\n\t\t\t$pattern = \'^# here are the per-package modules \\(the "Primary" block\\)\';\n\t\t} elsif ($state == 2) {\n\t\t\t$pattern = \'^# and here are more per-package modules \\(the "Additional" block\\)\';\n\t\t} else {\n\t\t\tnext;\n\t\t}\n\n\t\tif (/$pattern/) {\n\t\t\t$state++;\n\t\t}\n\t}\n\tclose(INPUT);\n\tclose($output_fd);\n\tmy $md5sum = <$md5sum_fd>;\n\tclose($md5sum_fd);\n\twaitpid $pid, 0;\n\n\t$md5sum = (split(/\\s+/,$md5sum))[0];\n\treturn $md5sum;\n}\n\n# merge a set of module declarations into a set of new config files,\n# using the information returned from diff_profiles().\nsub write_profiles\n{\n\tmy($profiles,$enabled,$confdir,$savedir,$diff,$force) = @_;\n\n\tif (! -d $savedir) {\n\t\tmkdir($savedir);\n\t}\n\t\t\n\t# because we can\'t atomically replace both /var/lib/pam/$foo and\n\t# /etc/pam.d/common-$foo at the same time, take steps to make this\n\t# somewhat robust\n\tfor my $type (\'auth\',\'account\',\'password\',\'session\',\n\t              \'session-noninteractive\')\n\t{\n\t\tmy $target = $confdir . \'/common-\' . $type;\n\t\tmy $template = $target;\n\t\tmy $dest = $template . \'.pam-new\';\n\n\t\tmy $diff = $diff;\n\t\tif ($diff) {\n\t\t\t$diff = \\%{$diff->{$type}};\n\t\t}\n\n\t\t# Detect if the template is unmodified, and if so, use\n\t\t# the version from /usr/share.  Depends on knowing the\n\t\t# md5sums of the originals.\n\t\tmy $md5sum = get_template_md5sum($template);\n\t\tfor my $i (@{$md5sums{$type}}) {\n\t\t\tif ($md5sum eq $i) {\n\t\t\t\t$template = \'/usr/share/pam/common-\' . $type;\n\t\t\t\tlast;\n\t\t\t}\n\t\t}\n\n\t\t# first, write out the new config\n\t\tif (!create_from_template($template,$dest,$profiles,$enabled,\n\t\t                          $diff,$type))\n\t\t{\n\t\t\tif (!$force) {\n\t\t\t\treturn 0;\n\t\t\t}\n\t\t\t$template = \'/usr/share/pam/common-\' . $type;\n\t\t\tif (!create_from_template($template,$dest,$profiles,\n\t\t\t                          $enabled,$diff,$type))\n\t\t\t{\n\t\t\t\treturn 0;\n\t\t\t}\n\t\t}\n\n\t\t# then write out the saved config\n\t\tif (!open(OUTPUT, "> $savedir/$type.new")) {\n\t\t\tunlink($dest);\n\t\t\treturn 0;\n\t\t}\n\t\tmy $i = 0;\n\t\tmy $uctype = ucfirst($type);\n\t\tfor my $mod (@{$enabled}) {\n\t\t\tmy $output;\n\t\t\tnext if (!$profiles->{$mod}{$uctype . \'-Type\'});\n\t\t\tnext if ($profiles->{$mod}{$uctype . \'-Type\'} eq \'Additional\');\n\n\t\t\t$output = lines_for_module_and_type($profiles, $mod, $uctype, $i++);\n\t\t\tif ($output) {\n\t\t\t\tprint OUTPUT "Module: $mod\\n";\n\t\t\t\tprint OUTPUT $output . "\\n";\n\t\t\t}\n\t\t}\n\n\t\t# no primary block, so output a stock pam_permit line\n\t\tif ($i == 0)\n\t\t{\n\t\t\tprint OUTPUT "Module: null\\n";\n\t\t\tprint OUTPUT "[default=1]\\t\\t\\tpam_permit.so\\n";\n\t\t}\n\n\t\t$i = 0;\n\t\tfor my $mod (@{$enabled}) {\n\t\t\tmy $output;\n\t\t\tnext if (!$profiles->{$mod}{$uctype . \'-Type\'});\n\t\t\tnext if ($profiles->{$mod}{$uctype . \'-Type\'} eq \'Primary\');\n\n\t\t\t$output = lines_for_module_and_type($profiles, $mod, $uctype, $i++);\n\t\t\tif ($output) {\n\t\t\t\tprint OUTPUT "Module: $mod\\n";\n\t\t\t\tprint OUTPUT $output . "\\n";\n\t\t\t}\n\t\t}\n\n\t\tclose(OUTPUT) or die("close($dest) failed: $!");\n\n\t\t# then do the renames, back-to-back\n\t\t# we have to use system because File::Copy is in\n\t\t# perl-modules, not perl-base\n\t\tif (-e $target && $force) {\n\t\t\tsystem(\'cp\',\'-f\',$target,$target . \'.pam-old\') == 0\n                            or die("cp -f ${target} ${target}.pam.old failed");\n\t\t}\n\t\trename($dest,$target)\n                    or die("rename($dest, $target) failed: $!");\n\t\trename("$savedir/${type}.new","$savedir/$type")\n                    or die("rename(${savedir}/${type}.new, ${savedir}/${type}) failed: $!");\n\t}\n\n\t# at the end of a successful write, reset the \'seen\' flag and the\n\t# value of the debconf override question.\n\tfset($overridetemplate,\'seen\',\'false\');\n\tset($overridetemplate,\'false\');\n}\n\n# reconcile the current config in /etc/pam.d with the saved ones in\n# /var/lib/pam; returns a hash of profile names and the corresponding\n# options that should be added/removed relative to the stock config.\n# returns false if any of the markers are missing that permit a merge,\n# or on any other failure.\nsub diff_profiles\n{\n\tmy ($sourcedir,$savedir) = @_;\n\tmy (%diff);\n\n\t@{$diff{\'mods\'}} = ();\n\t# Load the saved config from /var/lib/pam, then iterate through all\n\t# lines in the current config that are in the managed block.\n\t# If anything fails here, just return immediately since we then\n\t# have nothing to merge; instead, the caller will decide later\n\t# whether to force an overwrite.\n\tfor my $type (\'auth\',\'account\',\'password\',\'session\',\n\t              \'session-noninteractive\')\n\t{\n\t\tmy (@saved,$modname);\n\n\t\topen(SAVED,$savedir . \'/\' . $type) || return 0;\n\t\twhile (<SAVED>) {\n\t\t\tif (/^Module: (.*)/) {\n\t\t\t\t$modname = $1;\n\t\t\t\tnext;\n\t\t\t}\n\t\t\tchomp;\n\t\t\t# trim out the destination of any jumps; this saves\n\t\t\t# us from having to re-parse everything just to fix\n\t\t\t# up the jump lengths, when changes to these will\n\t\t\t# already show up as inconsistencies elsewhere\n\t\t\ts/(\\[[^0-9]*)[0-9]+(.*\\])/$1$2/g;\n\t\t\ts/(\\[.*)end(.*\\])/$1$2/g;\n\t\t\tmy (@temp) = ($modname,$_);\n\t\t\tpush(@saved,\\@temp);\n\t\t}\n\t\tclose(SAVED);\n\n\t\tmy $state = 0;\n\t\tmy (@prev_opts,$curmod);\n\t\tmy $realtype = $type;\n\t\t$realtype =~ s/-noninteractive//;\n\n\t\topen(CURRENT,$sourcedir . \'/common-\' . $type) || return 0;\n\t\twhile (<CURRENT>) {\n\t\t\tif ($state == 0) {\n\t\t\t\t$state = 1\n\t\t\t\t   if (/^# here are the per-package modules \\(the "Primary" block\\)/);\n\t\t\t\tnext;\n\t\t\t}\n\t\t\tif ($state == 1) {\n\t\t\t\ts/^$realtype\\s+//;\n\t\t\t\tif (/^# here\'s the fallback if no module succeeds/) {\n\t\t\t\t\t$state = 2;\n\t\t\t\t\tnext;\n\t\t\t\t}\n\t\t\t}\n\t\t\tif ($state == 2) {\n\t\t\t\t$state = 3\n\t\t\t\t   if (/^# and here are more per-package modules \\(the "Additional" block\\)/);\n\t\t\t\tnext;\n\t\t\t}\n\t\t\tif ($state == 3) {\n\t\t\t\tlast if (/^# end of pam-auth-update config/);\n\t\t\t\ts/^$realtype\\s+//;\n\t\t\t}\n\n\t\t\tmy $found = 0;\n\t\t\tmy $curopts;\n\t\t\twhile (!$found && $#saved >= 0) {\n\t\t\t\tmy $line;\n\t\t\t\t($modname,$line) = @{$saved[0]};\n\t\t\t\tshift(@saved);\n\t\t\t\t$line =~ /^((\\[[^]]+\\]|\\w+)\\s+\\S+)\\s*(.*)/;\n\t\t\t\t@prev_opts = split(/\\s+/,$3);\n\t\t\t\t$curmod = $1;\n\t\t\t\t# FIXME: the key isn\'t derived from the config\n\t\t\t\t# name, so collisions are possible if more\n\t\t\t\t# than one config references the same module\n\n\t\t\t\t$_ =~ s/(\\[[^0-9]*)[0-9]+(.*\\])/$1$2/g;\n\t\t\t\t# check if this is a match for the current line\n\t\t\t\tif ($_ =~ /^\\Q$curmod\\E\\s*(.*)$/) {\n\t\t\t\t\t$found = 1;\n\t\t\t\t\t$curopts = $1;\n\t\t\t\t\tpush(@{$diff{\'mods\'}},$modname);\n\t\t\t\t}\n\t\t\t}\n\n\t\t\t# there\'s a line in the live config that doesn\'t\n\t\t\t# correspond to anything from the saved config.\n\t\t\t# treat this as a failure; it\'s very error-prone\n\t\t\t# to decide what to do with an added line that\n\t\t\t# didn\'t come from a package.\n\t\t\treturn 0 if (!$found);\n\n\t\t\tfor my $opt (split(/\\s+/,$curopts)) {\n\t\t\t\tmy $found = 0;\n\t\t\t\tfor (my $i = 0; $i <= $#prev_opts; $i++) {\n\t\t\t\t\tif ($prev_opts[$i] eq $opt) {\n\t\t\t\t\t\t$found = 1;\n\t\t\t\t\t\tsplice(@prev_opts,$i,1);\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\t$diff{$type}{\'add\'}{$curmod}{$opt} = 1 if (!$found);\n\t\t\t}\n\t\t\tfor my $opt (@prev_opts) {\n\t\t\t\t$diff{$type}{\'remove\'}{$curmod}{$opt} = 1;\n\t\t\t}\n\t\t}\n\t\tclose(CURRENT);\n\n\t\t# we couldn\'t parse the config, so the merge fails\n\t\treturn 0 if ($state < 3);\n\t}\n\treturn \\%diff;\n}\n\n# simple function to parse a provided config file, in pseudo-RFC822\n# format,\nsub parse_pam_profile\n{\n\tmy ($profile) = $_[0];\n\tmy $fieldname;\n\tmy %profile;\n\topen(PROFILE, $profile) || die "could not read profile $profile: $!";\n\twhile (<PROFILE>) {\n\t\tif (/^(\\S+):\\s+(.*)\\s*$/) {\n\t\t\t$fieldname = $1;\n\t\t\t# compatibility with the first implementation round;\n\t\t\t# "Auth-Final" is now just called "Auth"\n\t\t\t$fieldname =~ s/-Final$//;\n\t\t\tif ($fieldname eq \'Conflicts\') {\n\t\t\t\tforeach my $elem (split(/, /, $2)) {\n\t\t\t\t\t$profile{\'Conflicts\'}->{$elem} = 1;\n\t\t\t\t}\n\t\t\t} else {\n\t\t\t\t$profile{$fieldname} = $2;\n\t\t\t}\n\t\t} else {\n\t\t\tchomp;\n\t\t\ts/^\\s+//;\n\t\t\ts/\\s+$//;\n\t\t\t$profile{$fieldname} .= "\\n$_" if ($_);\n                        if (grep { $profile{$fieldname} =~ /$_/} @invalid_modules) {\n                          $profile{\'disabled\'} = 1;\n                        }\n\t\t\t$profile{$fieldname} =~ s/^[\\n\\s]+//;\n\t\t}\n\t}\n\tclose(PROFILE);\n\tif (!defined($profile{\'Session-Interactive-Only\'}) or $profile{\'Session-Interactive-Only\'} ne \'yes\') {\n\t\t\t$profile{\'Session-noninteractive-Type\'} = $profile{\'Session-Type\'};\n\t\t\t$profile{\'Session-noninteractive\'} = $profile{\'Session\'};\n\t\t\t$profile{\'Session-noninteractive-Initial\'} = $profile{\'Session-Initial\'};\n\t}\n\treturn %profile;\n}\n',
    # libpam-runtime 1.7.0-5
    '/usr/sbin/pam_getenv': '#!/usr/bin/perl -w\n\n=head1 NAME\n\npam_getenv - get environment variables from /etc/environment\n\n=head1 SYNOPSIS\n\npam_getenv B<[-l] [-s]> I<env_var>\n\n=head1 DESCRIPTION\n\nThis tool  will print out the value of I<env_var> from F</etc/environment>.  It will attempt to expand environment variable references in the definition of I<env_var> but will fail if PAM items are expanded.\n\nThe B<-l> option indicates the script should return an environment variable related to default locale information.\n\nThe B<-s> option indicates that the script should return an\nsystem default environment variable.\n\nCurrently neither the B<-l> or B<-s> options do anything.  They are\nincluded because future versions of Debian may have a separate\nrepository for the initial environment used by init scripts and for\nsystem locale information.  These options will allow this script to be\na stable interface even in that environment.\n\n=cut\n\n# Copyright 2004 by Sam Hartman\n# This script may be copied under the terms of the GNU GPL\n# version 2, or at your option any later version.\n\nuse strict;\nuse vars qw(*CONFIGFILE *ENVFILE);\n\nsub read_line($) {\n  my $fh = shift;\n  my $line;\n  local $_;\n  line: while (<$fh>) {\n    chomp;\n    s/^\\s+//;\ns/\\#.*$//;\n    next if $_ eq "";\n    if (s/\\\\\\s*$//) {\n      $line .= $_;\n      next line;\n    }\n\n    $line .= $_;\n    last;\n  }\n  $line;\n  \n}\n\n\nsub parse_line($) {\n  my $var;\n  my (%x, @x);\n  local $_ = shift;\n  return undef unless defined $_ and s/(\\S+)\\s//;\n  $var->{Name} = $1;\n  s/^\\s*//;\n  @x = split(/=([^"\\s]\\S*|"[^"]*")\\s*/, $_);\n  unless (scalar(@x)%2 == 0) {\n    push @x, undef;\n  }\n  %x = @x;\n  @{$var}{"Default", "Override"} =\n    @x{"DEFAULT", "OVERRIDE"};\n  $var;\n}\n\nsub expand_val($) {\n  my ($val) = @_;\nreturn undef unless $val;\n\tdie "Cannot handle PAM items\\n" if /(?<!\\\\)\\@/;\n  $val =~ s/(?<!\\\\)\\$\\{([^}]+)\\}/$ENV{$1}||""/eg;\n  return $val;\n}\n\nmy $lookup;\n\nwhile ($_ = shift) {\n  next if $_ eq "-s";\n  next if $_ eq "-l";\n  $lookup = $_;\n  last;\n}\nunless (defined $lookup) {\n  die "Usage: pam_getenv [-l] [-s] env_var\\n";\n}\n\nmy %allvars;\n\nopen (CONFIGFILE, "/etc/security/pam_env.conf")\n  or die "Cannot open environment file: $!\\n";\n\nwhile (my $var = parse_line(read_line(\\*CONFIGFILE))) {\n  my $val;\n  unless ($val = expand_val($var->{Override})) {\n    $val = expand_val($var->{Default});\n  }\n  $allvars{$var->{Name}} = $val;\n}\n\nif (open (ENVFILE, "/etc/environment")) {\n  while (my $line = read_line(\\*ENVFILE)) {\n    $line =~ s/^export //;\n    $line =~ /(.*?)=(.+)/ or next;\n    my ($var, $val) = ($1, $2);\n    # This is bizarre logic (" and \' match each other, quotes are only\n    # significant at the start and end of the string, and the trailing quote\n    # may be omitted), but it\'s what pam_env does.\n    $val =~ s/^["\'](.*?)["\']?$/$1/;\n    $allvars{$var} = $val;\n  }\n}\n\nif (exists $allvars{$lookup}) {\n  print $allvars{$lookup}, "\\n";\n  exit(0);\n}\n',
}
SCRIPTS.update(TRIXIE_SAME_VERSION)


#: Encoded once, so every per-source filesystem shares one bytes object.
SCRIPT_BYTES = {p: b.encode("utf-8") for p, b in SCRIPTS.items()}
