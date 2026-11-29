"""dpkg's own record of each package, measured on Debian 13 (trixie).

Generated 2026-11-23 from a real trixie VM (VM 940) carrying the persona's
packages: `dpkg-query -W` with every field /var/lib/dpkg/status holds, plus
the long descriptions and conffiles. fakeshell renders /var/lib/dpkg/status,
`dpkg -s`, `dpkg -l` and apt-cache depends/rdepends/show from it, so the
fields a real status file carries -- Maintainer, Multi-Arch, Depends,
Breaks, Provides, Homepage, the long description -- are the real ones
rather than "Debian QA Group" and "Debian <name> package".

Versions here are the reference VM's (13.8); the persona keeps its own
(13.6), and only the version-independent fields are taken from this table.
"""

PACKAGES = {'adduser': {'Architecture': 'all',
             'Conffiles': ' /etc/adduser.conf ef23042097ebb0d1075254f888c3c394\n'
                          ' /etc/deluser.conf 11a06baf8245fd8d690b99024d228c1f',
             'Depends': 'passwd (>= 1:4.17.2-5)',
             'Description': 'add and remove users and groups\n'
                            " This package includes the 'adduser' and 'deluser' commands for "
                            'creating\n'
                            ' and removing users.\n'
                            ' .\n'
                            "  - 'adduser' creates new users and groups and adds existing users "
                            'to\n'
                            '    existing groups;\n'
                            "  - 'deluser' removes users and groups and removes users from a "
                            'given\n'
                            '    group.\n'
                            ' .\n'
                            " Adding users with 'adduser' is much easier than adding them "
                            'manually.\n'
                            " 'Adduser' will choose UID and GID values that conform to Debian "
                            'policy,\n'
                            ' create a home directory, copy skeletal user configuration, and\n'
                            " automate setting initial values for the user's password, real name\n"
                            ' and so on.\n'
                            ' .\n'
                            " 'Deluser' can back up and remove users' home directories\n"
                            ' and mail spool or all the files they own on the system.\n'
                            ' .\n'
                            ' A custom script can be executed after each of the commands.\n'
                            ' .\n'
                            " 'Adduser' and 'Deluser' are intended to be used by the local\n"
                            " administrator in lieu of the tools from the 'useradd' suite, and\n"
                            ' they provide support for easy use from Debian package maintainer\n'
                            ' scripts, functioning as kind of a policy layer to make those '
                            'scripts\n'
                            ' easier and more stable to write and maintain.',
             'Essential': 'no',
             'Installed-Size': '428',
             'Maintainer': 'Debian Adduser Developers <adduser@packages.debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'important',
             'Protected': 'no',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Suggests': 'liblocale-gettext-perl, perl, cron, quota',
             'Summary': 'add and remove users and groups',
             'Version': '3.152'},
 'apparmor': {'Architecture': 'amd64',
              'Breaks': 'apparmor-profiles-extra (<< 1.21), fcitx-data (<< 1:4.2.9.1-1ubuntu2), '
                        'snapd (<< 2.44.3+20.04~)',
              'Conffiles': ' /etc/apparmor.d/1password a9fbdb7bc17bb4c908208c2c51e35f33\n'
                           ' /etc/apparmor.d/Discord 67bd979bd52072a84fc19480c5dd8ead\n'
                           ' /etc/apparmor.d/MongoDB_Compass 3f33e671cd57320de31656afa9886136\n'
                           ' /etc/apparmor.d/QtWebEngineProcess 0fe91825545b5a8375ad4f06219eb47b\n'
                           ' /etc/apparmor.d/Xorg 25cd9acc04162704f4a7d1653913bb8f\n'
                           ' /etc/apparmor.d/abi/3.0 f97e410509c5def279aa227c7de12e06\n'
                           ' /etc/apparmor.d/abi/4.0 f17b0a97806d733b5b884d8a1c2fea37\n'
                           ' /etc/apparmor.d/abi/kernel-5.4-outoftree-network '
                           '57b68acd4e6418fe5a06dc8c04713e3d\n'
                           ' /etc/apparmor.d/abi/kernel-5.4-vanilla '
                           '77047e6f0b014fa8bf27681998382044\n'
                           ' /etc/apparmor.d/abstractions/X 5806074c4a1addf58b361f9586434091\n'
                           ' /etc/apparmor.d/abstractions/apache2-common '
                           '904b490fb92cef37b2fa236bfbc1630f\n'
                           ' /etc/apparmor.d/abstractions/apparmor_api/change_profile '
                           'ebc3b740aa2c79ff9a09f072e67ab569\n'
                           ' /etc/apparmor.d/abstractions/apparmor_api/examine '
                           '7a0bb94ed3f1c4746e10159933e83376\n'
                           ' /etc/apparmor.d/abstractions/apparmor_api/find_mountpoint '
                           '33f8d5e37df9caec4028d295c8988ba1\n'
                           ' /etc/apparmor.d/abstractions/apparmor_api/introspect '
                           '9937e7f2a2ca88cd947570f18df7a942\n'
                           ' /etc/apparmor.d/abstractions/apparmor_api/is_enabled '
                           '16256dfcfa3c4bc6f97a956fcc254fb5\n'
                           ' /etc/apparmor.d/abstractions/aspell 0443ce39f2e74dde8bc99d67578ea777\n'
                           ' /etc/apparmor.d/abstractions/audio c0ac7361d58a8c0b1b2ab3d440ca9577\n'
                           ' /etc/apparmor.d/abstractions/authentication '
                           'd21c8ea53bfc1712f086be6cd367194d\n'
                           ' /etc/apparmor.d/abstractions/base 75ee3729f08b8df570d52727200e70ca\n'
                           ' /etc/apparmor.d/abstractions/bash 9663d039f0152b70cc659e4a25bef566\n'
                           ' /etc/apparmor.d/abstractions/consoles '
                           '3414c1cb4c1a951888a84761d1455c6d\n'
                           ' /etc/apparmor.d/abstractions/crypto 0b2705ea2a45989da8cbf6f72f633ecb\n'
                           ' /etc/apparmor.d/abstractions/cups-client '
                           'aa077a620ae08407f42e743bb9661165\n'
                           ' /etc/apparmor.d/abstractions/dbus 5722cf7a9deb175a1ad0b2bd2311e358\n'
                           ' /etc/apparmor.d/abstractions/dbus-accessibility '
                           '99eef485f32c58839618af9a5a4b355b\n'
                           ' /etc/apparmor.d/abstractions/dbus-accessibility-strict '
                           '53a9eb9b0c2c0125eefa2990d2db5cf7\n'
                           ' /etc/apparmor.d/abstractions/dbus-network-manager-strict '
                           '122f241d720192cb38d6967bc23e356f\n'
                           ' /etc/apparmor.d/abstractions/dbus-session '
                           '35d364589e04be56979be11e2f7e31d5\n'
                           ' /etc/apparmor.d/abstractions/dbus-session-strict '
                           '1181eeeb79d894eaf2744bf7033a06d8\n'
                           ' /etc/apparmor.d/abstractions/dbus-strict '
                           '9d0a9ef3255f550687366cd4126f34d0\n'
                           ' /etc/apparmor.d/abstractions/dconf d72f07955f65089718b126f432177b55\n'
                           ' /etc/apparmor.d/abstractions/devices-usb '
                           '46738c324ffb6ed02604cbd6bb8ef4d3\n'
                           ' /etc/apparmor.d/abstractions/devices-usb-read '
                           'e937f11891d50a4fa0e4947b6977c937\n'
                           ' /etc/apparmor.d/abstractions/dovecot-common '
                           'c039273aaa213aca51a5213cdd15fed2\n'
                           ' /etc/apparmor.d/abstractions/dri-common '
                           '1d2f9b132358d514c1f93560b1988acb\n'
                           ' /etc/apparmor.d/abstractions/dri-enumerate '
                           '625ff20775a56ffba1fb3f0afb983617\n'
                           ' /etc/apparmor.d/abstractions/enchant '
                           'cd0a41e810a99aeeab33aa7d074ff510\n'
                           ' /etc/apparmor.d/abstractions/exo-open '
                           'c9c0e92a3d96bd795af54343ca2f7247\n'
                           ' /etc/apparmor.d/abstractions/fcitx 7b92a08259791096efa9ec4aaf42c65d\n'
                           ' /etc/apparmor.d/abstractions/fcitx-strict '
                           '1e6ee44d280a11a849bb777d1ca9379b\n'
                           ' /etc/apparmor.d/abstractions/fonts 2a254d9d6f5bc6ac1dc73214193083cd\n'
                           ' /etc/apparmor.d/abstractions/freedesktop.org '
                           '664072bd486c679d2a0b5aa4643daa6c\n'
                           ' /etc/apparmor.d/abstractions/gio-open '
                           'e056aa1df18785c584f2f8e734a865b6\n'
                           ' /etc/apparmor.d/abstractions/gnome 8f5adb68ce9ba21cd218f4ccd0e342eb\n'
                           ' /etc/apparmor.d/abstractions/gnupg 2b9899ae239d51a6cd93ccc82c52d234\n'
                           ' /etc/apparmor.d/abstractions/groff 9ac220293c87a17fbd9c8664231b7136\n'
                           ' /etc/apparmor.d/abstractions/gtk c3e77ec5a57f6c5996749b636b257d40\n'
                           ' /etc/apparmor.d/abstractions/gvfs-open '
                           '0aa5a1831e2f3321032fcbb78c75e17f\n'
                           ' /etc/apparmor.d/abstractions/hosts_access '
                           '9932e0e59cf8a3b86aff275430db7f79\n'
                           ' /etc/apparmor.d/abstractions/ibus cbdc8f7f4aa4192caa920edf6b27c101\n'
                           ' /etc/apparmor.d/abstractions/kde 9d3df34ba20b1d1f2a171e6003a64a50\n'
                           ' /etc/apparmor.d/abstractions/kde-globals-write '
                           '66b5c9d5f6b1be675ea41b93e2a40e86\n'
                           ' /etc/apparmor.d/abstractions/kde-icon-cache-write '
                           '5812ee3c6e213036512c4dd28a45b0c0\n'
                           ' /etc/apparmor.d/abstractions/kde-language-write '
                           'f99c8ecacf0f94aafb402e4bda6ff9f0\n'
                           ' /etc/apparmor.d/abstractions/kde-open5 '
                           'dc4ab3305486c36b4fc34b8d075cb706\n'
                           ' /etc/apparmor.d/abstractions/kerberosclient '
                           '70be1b7c525d98654011a7f0bf8b9634\n'
                           ' /etc/apparmor.d/abstractions/ldapclient '
                           'fa595508690d29fb8ef3bc7f35cd3d34\n'
                           ' /etc/apparmor.d/abstractions/libpam-systemd '
                           'bab0769af2d7ec03fb89ebcc7dba5133\n'
                           ' /etc/apparmor.d/abstractions/likewise '
                           'e2eff3c963b34543b78a2e7e92c2832b\n'
                           ' /etc/apparmor.d/abstractions/mdns f60fb04172f264ca93dd91f376c6d198\n'
                           ' /etc/apparmor.d/abstractions/mesa bd29b5ab13805dbc1a0a81fc63970027\n'
                           ' /etc/apparmor.d/abstractions/mir 3ca5ef4b46fdf1e182a96d6560ff26e1\n'
                           ' /etc/apparmor.d/abstractions/mozc a3d1ff87b7822abd5fcaed6844dc296a\n'
                           ' /etc/apparmor.d/abstractions/mysql b12fe1f2bbab642e5851c281986057d0\n'
                           ' /etc/apparmor.d/abstractions/nameservice '
                           '0bfb6b6b48e8b71a40b3772204ec1722\n'
                           ' /etc/apparmor.d/abstractions/nameservice-strict '
                           'a7caf547d8c0ac5fd11723218f2208b8\n'
                           ' /etc/apparmor.d/abstractions/nis 30256a48a705a362b6bc496d2024aa3c\n'
                           ' /etc/apparmor.d/abstractions/nss-systemd '
                           '7ed15a941f68ba8326ba03d6d282a4c1\n'
                           ' /etc/apparmor.d/abstractions/nvidia 4927cd22ab0f892bc619cc0f1912923e\n'
                           ' /etc/apparmor.d/abstractions/opencl 2760fba2c4606e11942737d471cd94e7\n'
                           ' /etc/apparmor.d/abstractions/opencl-common '
                           '7d6341d69734db1e449b00784d465c70\n'
                           ' /etc/apparmor.d/abstractions/opencl-intel '
                           '7434f8469b7ac7dd5e3dc77acdf40b99\n'
                           ' /etc/apparmor.d/abstractions/opencl-mesa '
                           'e157c360ed8cc0a1f5f883be73f2a416\n'
                           ' /etc/apparmor.d/abstractions/opencl-nvidia '
                           '3f7bdad6f0b991ca1de64bf855d01664\n'
                           ' /etc/apparmor.d/abstractions/opencl-pocl '
                           '88d670a534ccdb1b48cff6f90163b563\n'
                           ' /etc/apparmor.d/abstractions/openssl '
                           'fb8cf830a6be79f9c356e0d73f880ce4\n'
                           ' /etc/apparmor.d/abstractions/orbit2 e7ac7aea7951ccb6e9078265f9a2b9ff\n'
                           ' /etc/apparmor.d/abstractions/p11-kit '
                           'ca4ba017568739d7150f162ec69036e0\n'
                           ' /etc/apparmor.d/abstractions/perl e1913931bfed156d33fe313d49f5bd0d\n'
                           ' /etc/apparmor.d/abstractions/php e1e93bdbc2c95b820f34d81e863edb80\n'
                           ' /etc/apparmor.d/abstractions/php-worker '
                           'fa7a754d5b039a507084094a3d3a8e68\n'
                           ' /etc/apparmor.d/abstractions/php5 cf013176d89542d9b5931cd1c6ff5096\n'
                           ' /etc/apparmor.d/abstractions/postfix-common '
                           '48ff0b5d3ffd8a97e305c85ed7b10475\n'
                           ' /etc/apparmor.d/abstractions/private-files '
                           '971749f2d6112faa125c848f739c8752\n'
                           ' /etc/apparmor.d/abstractions/private-files-strict '
                           '3dd8bfaf6f4405b56e526de085087369\n'
                           ' /etc/apparmor.d/abstractions/python d4115aba2e29fc49196619af73de8edc\n'
                           ' /etc/apparmor.d/abstractions/qt5 225b633954b4552cd1e1a7b6c0034956\n'
                           ' /etc/apparmor.d/abstractions/qt5-compose-cache-write '
                           '3cbd481cf1e9aadae90118b4614c9f7b\n'
                           ' /etc/apparmor.d/abstractions/qt5-settings-write '
                           '2341b9405a1923ce1f7c614ac68138c0\n'
                           ' /etc/apparmor.d/abstractions/qt6 2a3ee46c6fb23f699698c0bb4e2bfdd1\n'
                           ' /etc/apparmor.d/abstractions/qt6-compose-cache-write '
                           '25936cd91d82ab739be7949d33736b9b\n'
                           ' /etc/apparmor.d/abstractions/qt6-settings-write '
                           'e2d8e128c2138a2656d9d9adf1408f8d\n'
                           ' /etc/apparmor.d/abstractions/recent-documents-write '
                           '57bfcdf4fc0f790c4a51f2678f4fdd17\n'
                           ' /etc/apparmor.d/abstractions/ruby 647a1c14accb31774540d8b7e14811a5\n'
                           ' /etc/apparmor.d/abstractions/samba 80ac5ea6902855b6e9cc84cf90c86a23\n'
                           ' /etc/apparmor.d/abstractions/samba-rpcd '
                           'dd45d69fae139d7d3121af8f2a28d884\n'
                           ' /etc/apparmor.d/abstractions/smbpass '
                           '98782c8623443b1ac4477222824526ee\n'
                           ' /etc/apparmor.d/abstractions/snap_browsers '
                           'd62388a5173f6945ebb1f41b9ec5c07b\n'
                           ' /etc/apparmor.d/abstractions/ssl_certs '
                           '5bf050da765885e2e2c3440d1ffe2d6a\n'
                           ' /etc/apparmor.d/abstractions/ssl_keys '
                           'f804c6623c0b8584153ca06051342c00\n'
                           ' /etc/apparmor.d/abstractions/svn-repositories '
                           'f281784467cdf8f7f830337a5ba7f5c9\n'
                           ' /etc/apparmor.d/abstractions/terminfo '
                           'd8f33832aa43cfbe19207384af0e3396\n'
                           ' /etc/apparmor.d/abstractions/transmission-common '
                           'c1459adbbdbef0304bc0d1030fb55476\n'
                           ' /etc/apparmor.d/abstractions/trash 77f74bce1c671f56cf013ec880664499\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-bittorrent-clients '
                           'bc214039e36aed33834aefca14fcb9e1\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers '
                           '1964f219262f91c8b97b3cab3c5b1a15\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/java '
                           'a9387035914b3de93f96c99418dd306a\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/kde '
                           'fb384b79814196058f69c581734c2bf3\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/mailto '
                           '8ee5eeea9b891d9dd037cb16b37605a6\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/multimedia '
                           'e8cda78bbc9882532d0f3c8048e85d7c\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/plugins-common '
                           'a015fbc234f8ecba0c1db8d1c50efb0b\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/productivity '
                           '6fbd4a5744bbd882c3eec994bc6d0fb0\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/text-editors '
                           '3d486fae7348f69946dfd58f5b6e9747\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/ubuntu-integration '
                           '3a29e910c7229ebf8efb8d7186d82f6f\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/ubuntu-integration-xul '
                           'd0ff22a6313a0fbf4a4f7da7b5576307\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-browsers.d/user-files '
                           'ad32d9011654972455c717bbe978b705\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-console-browsers '
                           '6215673c66fd3e54cb6e1271f9aa0029\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-console-email '
                           '0ff7d2311f36eba04ef50ec8261de8de\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-email '
                           '3aef68a8ce2190e2b0c32f3889fe2fbb\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-feed-readers '
                           '6d9f88c53a369529a5ff52573a051d90\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-gnome-terminal '
                           '8063a4cbeb334a914c7bf2a65e5f2c3c\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-helpers '
                           '765e4a4c6e05724fa6335c306dbd3ef8\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-konsole '
                           '3226c189b7aacae0b2616827fac54510\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-media-players '
                           'edc01db2f2804479007c463b005d7708\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-unity7-base '
                           '9f95ccd27db1a6d581f512b6d8045d13\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-unity7-launcher '
                           '6a9c25f230ba41e8289514d9a8f0f87e\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-unity7-messaging '
                           '69b93d5b6693179432ec7c33e1f30434\n'
                           ' /etc/apparmor.d/abstractions/ubuntu-xterm '
                           '7a896bda3883f05f19e46468fa01ec8b\n'
                           ' /etc/apparmor.d/abstractions/user-download '
                           '2c764a6e080a4549661404fe74d2bef2\n'
                           ' /etc/apparmor.d/abstractions/user-mail '
                           'fc821b70bcb3f4735ae58cbc328f60cc\n'
                           ' /etc/apparmor.d/abstractions/user-manpages '
                           'da6ee9a1273a3544813d0d280814ceb4\n'
                           ' /etc/apparmor.d/abstractions/user-tmp '
                           '637812127e85496565b15f092aa9028c\n'
                           ' /etc/apparmor.d/abstractions/user-write '
                           '5b2101d68ba7e9e1bb58b9806672ae5a\n'
                           ' /etc/apparmor.d/abstractions/video 8a9597db8db7dea3702c052a3378114b\n'
                           ' /etc/apparmor.d/abstractions/vulkan fdc603571a8600504f3dee14553e596b\n'
                           ' /etc/apparmor.d/abstractions/wayland '
                           'd8ef4acb801443585a0fa309234b63d7\n'
                           ' /etc/apparmor.d/abstractions/web-data '
                           'e46da21cb61d259f7410a72a32d2319d\n'
                           ' /etc/apparmor.d/abstractions/winbind '
                           '489fca3c058879cff0c69f160f453e82\n'
                           ' /etc/apparmor.d/abstractions/wutmp 40ffe49f2e745abc11c417a289c79dcb\n'
                           ' /etc/apparmor.d/abstractions/xad 40464a5c359d30d98d72702aba58255e\n'
                           ' /etc/apparmor.d/abstractions/xdg-desktop '
                           '5a0a148ee79a27a546e5618ecc17a0f8\n'
                           ' /etc/apparmor.d/abstractions/xdg-open '
                           '989de0df5dce3d28f223ec7e83288728\n'
                           ' /etc/apparmor.d/balena-etcher 41dc7a55c7739f6ca133d29413a414e0\n'
                           ' /etc/apparmor.d/brave c7e3828647deb93ba1524ba49f6b6c78\n'
                           ' /etc/apparmor.d/buildah 692a0246f1d9bde5bcd97a1c540ea4bf\n'
                           ' /etc/apparmor.d/busybox 69240224e4d5a5e2c6a7a9a84b39196f\n'
                           ' /etc/apparmor.d/cam d1ac502776782c6b264cda89a769b509\n'
                           ' /etc/apparmor.d/ch-checkns e6ed1d0331ec1651b1c117cfa791aca7\n'
                           ' /etc/apparmor.d/ch-run 4e8f28caf0d00397377439eb470caa0c\n'
                           ' /etc/apparmor.d/chrome 76e226068a9df356c67e7a3d470d1ebb\n'
                           ' /etc/apparmor.d/chromium 9bda08a9542da1fba8f05ad1c3965dc8\n'
                           ' /etc/apparmor.d/code 0f9bad29b9cf3ea8ab27f6b6f3796129\n'
                           ' /etc/apparmor.d/crun e098756fa8f9f1c8ca4049af47a74fd4\n'
                           ' /etc/apparmor.d/devhelp bd1226d7e9b4988bb3933684a4406914\n'
                           ' /etc/apparmor.d/element-desktop d39b0c4bff076ea329f5dbbaa82e2ba7\n'
                           ' /etc/apparmor.d/epiphany 6bda34c482685db22cea75a6ad7476ea\n'
                           ' /etc/apparmor.d/evolution b1f70bc4c650108fa213e8279225e0ec\n'
                           ' /etc/apparmor.d/firefox f1829bd518068599ea95e4b5a58b64c1\n'
                           ' /etc/apparmor.d/flatpak 6f8173f861fc3d78a5046d899d0b4b59\n'
                           ' /etc/apparmor.d/foliate c92d766801e2ac02123e0db70b97ea55\n'
                           ' /etc/apparmor.d/geary 6440c82a66a81d652075b99712a3cbda\n'
                           ' /etc/apparmor.d/github-desktop 2122e73f32672b2e657ae1458eb26727\n'
                           ' /etc/apparmor.d/goldendict de9f3bb31c80756ae55a31e8ed4a3be6\n'
                           ' /etc/apparmor.d/ipa_verify df74e854eac8b988f15d8b21f3f5ae44\n'
                           ' /etc/apparmor.d/kchmviewer b57ea6f66a082f50fc24ec3922bedd6f\n'
                           ' /etc/apparmor.d/keybase de653466fa5c38e2dd697794250c10a9\n'
                           ' /etc/apparmor.d/lc-compliance c6602ecb174135de2520abe7e2d66aeb\n'
                           ' /etc/apparmor.d/libcamerify d61830a55b0f5803dcb120e38ff514da\n'
                           ' /etc/apparmor.d/linux-sandbox 03ce2ec6971f9afeee6f7c2e9688baac\n'
                           ' /etc/apparmor.d/local/README c2697f764b5164f3b9195857290df7df\n'
                           ' /etc/apparmor.d/loupe 9cd53d4893feabf3a85bed91253b520f\n'
                           ' /etc/apparmor.d/lsb_release e658932af849b5084d780d69b792d6f6\n'
                           ' /etc/apparmor.d/lxc-attach 8e84c6f99b66f14957215c1ca65df341\n'
                           ' /etc/apparmor.d/lxc-create 9c61264b7dcdec579c99143f3b219cdb\n'
                           ' /etc/apparmor.d/lxc-destroy 3c5bf3780350b4854af5f6f1f6d86f39\n'
                           ' /etc/apparmor.d/lxc-execute 4727b3eba3181e290839953309d2db87\n'
                           ' /etc/apparmor.d/lxc-stop 4b96d873788cc6e9d064dd3bc495a4fe\n'
                           ' /etc/apparmor.d/lxc-unshare a9053aae62b0daa1d7fd9e62bafdcbeb\n'
                           ' /etc/apparmor.d/lxc-usernsexec 6bd0e80c5e92542b6b2d02352ee540ae\n'
                           ' /etc/apparmor.d/mmdebstrap a7e1ac1d7f16053f735f3b44a67840ee\n'
                           ' /etc/apparmor.d/msedge 285ddc96bdcca201f8ed35e38229a92a\n'
                           ' /etc/apparmor.d/nautilus 57287a789351c7416b3d96538253ced2\n'
                           ' /etc/apparmor.d/notepadqq 6c24799230bc8f06b33b3b461c7972c0\n'
                           ' /etc/apparmor.d/nvidia_modprobe 58c3ceb2fff91ebc2d14f8736651e8c0\n'
                           ' /etc/apparmor.d/obsidian 6bbf1654bfcd4ac1d702cd1adcfde542\n'
                           ' /etc/apparmor.d/opam 52c194ff83de698797647437047841d3\n'
                           ' /etc/apparmor.d/opera b09f37170593933806df51b1a2c136f9\n'
                           ' /etc/apparmor.d/pageedit c20709c6b0a79f13e964d92f7eb81a2f\n'
                           ' /etc/apparmor.d/plasmashell acb9b228db1a48a40babe30c5a720fbf\n'
                           ' /etc/apparmor.d/polypane b1cd95df33baaf4384ef5c14492ba096\n'
                           ' /etc/apparmor.d/privacybrowser dbb425e0980c7e1e9033b43aba864b76\n'
                           ' /etc/apparmor.d/qcam 5952fc84b00d8aec0e8e9d805bd31af2\n'
                           ' /etc/apparmor.d/qmapshack ce57b415f0b224b6b9e1674d3184568d\n'
                           ' /etc/apparmor.d/qutebrowser 1c9fc541582fe736ecc9b7eae42c20ad\n'
                           ' /etc/apparmor.d/rootlesskit a6718e232ff378f3271467a9124b4eea\n'
                           ' /etc/apparmor.d/rpm 1d6b51dd975371cc952856f4a3d625a6\n'
                           ' /etc/apparmor.d/rssguard cd9ed0429e53ea8b5d31e2d544585e5c\n'
                           ' /etc/apparmor.d/runc 7804e9ca52364d066d77b4e933a32e9d\n'
                           ' /etc/apparmor.d/sbuild aa6c48a176c7675b6379b3bc472f7b36\n'
                           ' /etc/apparmor.d/sbuild-abort 980aa7886c7d699fa82e00a05622f2ae\n'
                           ' /etc/apparmor.d/sbuild-adduser 112a248da646bc163dcd4c85cc513398\n'
                           ' /etc/apparmor.d/sbuild-apt a2760d995c3ed6351c6caa6036c77824\n'
                           ' /etc/apparmor.d/sbuild-checkpackages '
                           '28df04c2d77357791628b469d714b3cd\n'
                           ' /etc/apparmor.d/sbuild-clean 285348466992f20ba2c7f0be636582eb\n'
                           ' /etc/apparmor.d/sbuild-createchroot 60dd7e9294a900cb99ed562cd80b1697\n'
                           ' /etc/apparmor.d/sbuild-destroychroot '
                           '8fb5a5b82e1f063987637cb36f72e1c2\n'
                           ' /etc/apparmor.d/sbuild-distupgrade 7c03b762f860a178b2698f2692e72d58\n'
                           ' /etc/apparmor.d/sbuild-hold 977854e2589f32cdc821bc5273ca8992\n'
                           ' /etc/apparmor.d/sbuild-shell 4367cf117ad4d7c5ec799b5e28977fc3\n'
                           ' /etc/apparmor.d/sbuild-unhold 76bfc378e4c878a202c071ae483a1a0c\n'
                           ' /etc/apparmor.d/sbuild-update bb9fdcd6d13eeced28e306f04543a060\n'
                           ' /etc/apparmor.d/sbuild-upgrade acec41521c50aedd7dc9743f29e32437\n'
                           ' /etc/apparmor.d/scide 69d5df4d85f2d888fc6f3a2a02ae710e\n'
                           ' /etc/apparmor.d/signal-desktop 7e8b436217279ba903f2e9d84390a498\n'
                           ' /etc/apparmor.d/slack dcc561b40dfc7cd959533469d8a07083\n'
                           ' /etc/apparmor.d/slirp4netns 277e090c982c497832514e3cc8b225ba\n'
                           ' /etc/apparmor.d/steam 26615466c8cae2bfb8300d7474cb864c\n'
                           ' /etc/apparmor.d/stress-ng e3b5a8e8e142b48a79c4250371ac7a32\n'
                           ' /etc/apparmor.d/surfshark 1b389518cbaf6005b81044bd61424fe0\n'
                           ' /etc/apparmor.d/systemd-coredump fea0984f8368c0b1952b20b5d1727683\n'
                           ' /etc/apparmor.d/toybox 79e154a4d3eb631f3089396bd8713c5e\n'
                           ' /etc/apparmor.d/transmission 770afac60d6dce42130c7318a1eb702d\n'
                           ' /etc/apparmor.d/trinity 4a6f33f1d61c65a63138ad7f58e25d53\n'
                           ' /etc/apparmor.d/tunables/alias 3a4f5cae71b044f38c481adbe3642b33\n'
                           ' /etc/apparmor.d/tunables/apparmorfs e2074b490a25348fe38bb14a67189b50\n'
                           ' /etc/apparmor.d/tunables/dovecot 337ca6dc41c0ae4c156a7b111c946bb4\n'
                           ' /etc/apparmor.d/tunables/etc eaa7eb0aed2f57f233df1534219add7b\n'
                           ' /etc/apparmor.d/tunables/global 5bcd8895cb67489d5b619d24c14af7b1\n'
                           ' /etc/apparmor.d/tunables/home 18eda20e8b1a8d45955d582cd18dd621\n'
                           ' /etc/apparmor.d/tunables/home.d/site.local '
                           '3b274206fb06833ee3e151e351dad51b\n'
                           ' /etc/apparmor.d/tunables/kernelvars 1e1c274b547b8946eed0eff158300e03\n'
                           ' /etc/apparmor.d/tunables/multiarch 580f535cd1df7ac32d04cac4974274cd\n'
                           ' /etc/apparmor.d/tunables/multiarch.d/site.local '
                           '3c9eef1fbfb41fc452060086262e7bcb\n'
                           ' /etc/apparmor.d/tunables/proc 2065e74ad990713ead4b32002acdc82c\n'
                           ' /etc/apparmor.d/tunables/run 96ac843a343694802ade445fd351e43a\n'
                           ' /etc/apparmor.d/tunables/securityfs 94e4dd81e625ebb7e0ceb02fbd492612\n'
                           ' /etc/apparmor.d/tunables/share e11aafffd58011c5d832b98bc71372a7\n'
                           ' /etc/apparmor.d/tunables/sys 30f2fdf4695c26642ea02b5a2063cfbc\n'
                           ' /etc/apparmor.d/tunables/system 584175552218d1e2b143c27e4c193213\n'
                           ' /etc/apparmor.d/tunables/xdg-user-dirs '
                           '7eeab5e5987a04857db2f367b07ab4bb\n'
                           ' /etc/apparmor.d/tup 523fab6a982527f3477970aaa64b3e76\n'
                           ' /etc/apparmor.d/tuxedo-control-center '
                           '53cb9b6edee094984349ab0a1a38efda\n'
                           ' /etc/apparmor.d/unix-chkpwd e5ae1333886f1bead76b451a30cdc792\n'
                           ' /etc/apparmor.d/unprivileged_userns 5914011d9c5d9ac6454f3c0d704401ac\n'
                           ' /etc/apparmor.d/userbindmount 40677d9a5e9228b9203aa9b917b1dfab\n'
                           ' /etc/apparmor.d/uwsgi-core 1563f58f3bd1b679b27c5093b766daf4\n'
                           ' /etc/apparmor.d/vdens d5453365eeb2ef78bdabd230d2e528b6\n'
                           ' /etc/apparmor.d/virtiofsd 7a292c9bcbf7ed74ae7e3df8ad325b7b\n'
                           ' /etc/apparmor.d/vivaldi-bin 1838b1259fdf616a38b954132af05b30\n'
                           ' /etc/apparmor.d/vpnns 0f96d656c110471b7f355107b9e0d366\n'
                           ' /etc/apparmor.d/wike 5f663fc016cc49b2846bd749f0e54306\n'
                           ' /etc/apparmor.d/wpcom 8f77cd143ac7083c6678368773a21034\n'
                           ' /etc/apparmor/parser.conf d7e40e67ab0b99e89a8a81f15714b13b\n'
                           ' /etc/init.d/apparmor 42e157dc91f6554abefa2160c2bc42db',
              'Depends': 'debconf, debconf (>= 0.5) | debconf-2.0, libc6 (>= 2.38)',
              'Description': 'user-space parser utility for AppArmor\n'
                             ' apparmor provides the system initialization scripts needed to use '
                             'the\n'
                             ' AppArmor Mandatory Access Control system, including the AppArmor '
                             'Parser\n'
                             ' which is required to convert AppArmor text profiles into '
                             'machine-readable\n'
                             ' policies that are loaded into the kernel for use with the AppArmor '
                             'Linux\n'
                             ' Security Module.',
              'Essential': 'no',
              'Homepage': 'https://apparmor.net/',
              'Installed-Size': '3068',
              'Maintainer': 'Debian AppArmor Team <pkg-apparmor-team@lists.alioth.debian.org>',
              'Multi-Arch': 'no',
              'Priority': 'optional',
              'Protected': 'no',
              'Replaces': 'fcitx-data (<< 1:4.2.9.1-1ubuntu2)',
              'Section': 'admin',
              'Status': 'install ok installed',
              'Suggests': 'apparmor-profiles-extra, apparmor-utils',
              'Summary': 'user-space parser utility for AppArmor',
              'Version': '4.1.0-1'},
 'apt': {'Architecture': 'amd64',
         'Breaks': 'apt-transport-https (<< 1.5~alpha4~), apt-utils (<< 1.3~exp2~), aptitude (<< '
                   '0.8.10)',
         'Conffiles': ' /etc/apt/apt.conf.d/01autoremove 879455db9b938ce287b23383629aedce\n'
                      ' /etc/cron.daily/apt-compat 1400ab07a4a2905b04c33e3e93d42b7b\n'
                      ' /etc/logrotate.d/apt 179f2ed4f85cbaca12fa3d69c2a4a1c3',
         'Conflicts': 'apt-verify, libnettle8 (<< 3.9.1-2.2~)',
         'Depends': 'base-passwd (>= 3.6.1) | adduser, sqv (>= 1.3.0), libapt-pkg7.0 (>= 3.0.4), '
                    'debian-archive-keyring, libc6 (>= 2.38), libgcc-s1 (>= 3.0), libseccomp2 (>= '
                    '2.4.2), libssl3t64 (>= 3.0.0), libstdc++6 (>= 13.1), libsystemd0',
         'Description': 'commandline package manager\n'
                        ' This package provides commandline tools for searching and\n'
                        ' managing as well as querying information about packages\n'
                        ' as a low-level access to all features of the libapt-pkg library.\n'
                        ' .\n'
                        ' These include:\n'
                        '  * apt-get for retrieval of packages and information about them\n'
                        '    from authenticated sources and for installation, upgrade and\n'
                        '    removal of packages together with their dependencies\n'
                        '  * apt-cache for querying available information about installed\n'
                        '    as well as installable packages\n'
                        '  * apt-cdrom to use removable media as a source for packages\n'
                        '  * apt-config as an interface to the configuration settings\n'
                        '  * apt-extracttemplates is used by debconf to prompt for configuration\n'
                        '    questions before installation.',
         'Essential': 'no',
         'Installed-Size': '4481',
         'Maintainer': 'APT Development Team <deity@lists.debian.org>',
         'Multi-Arch': 'no',
         'Priority': 'required',
         'Protected': 'no',
         'Provides': 'apt-transport-https (= 3.0.4)',
         'Recommends': 'ca-certificates',
         'Replaces': 'apt-transport-https (<< 1.5~alpha4~), apt-utils (<< 1.3~exp2~)',
         'Section': 'admin',
         'Status': 'install ok installed',
         'Suggests': 'apt-doc, aptitude | synaptic | wajig, dpkg-dev (>= 1.17.2), gnupg | gnupg2 | '
                     'gnupg1, powermgmt-base',
         'Summary': 'commandline package manager',
         'Version': '3.0.4'},
 'apt-listchanges': {'Architecture': 'all',
                     'Conffiles': ' /etc/apt/apt.conf.d/20listchanges '
                                  '105aa4aeb0527308bf3a0c70151d7684',
                     'Depends': 'apt, python3-apt, python3-debconf, sensible-utils, ucf, debconf '
                                '(>= 0.5) | debconf-2.0, python3:any',
                     'Description': 'package change history notification tool\n'
                                    ' The tool apt-listchanges can compare a new version of a\n'
                                    ' package with the one currently installed and show what has '
                                    'been\n'
                                    ' changed, by extracting the relevant entries from the Debian '
                                    'changelog\n'
                                    ' and NEWS files.\n'
                                    ' .\n'
                                    ' It can be run on several .deb archives at a time to get a '
                                    'list of all\n'
                                    ' changes that would be caused by installing or upgrading a '
                                    'group of\n'
                                    ' packages. When configured as an APT plugin it will do this\n'
                                    ' automatically during upgrades.',
                     'Essential': 'no',
                     'Homepage': 'https://salsa.debian.org/debian/apt-listchanges/',
                     'Installed-Size': '553',
                     'Maintainer': 'Jonathan Kamens <jik@kamens.us>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'standard',
                     'Protected': 'no',
                     'Section': 'utils',
                     'Status': 'install ok installed',
                     'Suggests': 'default-mta | mail-transport-agent, python3-gi, www-browser, '
                                 'x-terminal-emulator',
                     'Summary': 'package change history notification tool',
                     'Version': '4.8'},
 'apt-utils': {'Architecture': 'amd64',
               'Depends': 'apt (= 3.0.4), libapt-pkg7.0 (>= 2.9.27+exp1), libc6 (>= 2.34), '
                          'libdb5.3t64, libgcc-s1 (>= 3.0), libstdc++6 (>= 13.1)',
               'Description': 'package management related utility programs\n'
                              ' This package contains some less used commandline utilities '
                              'related\n'
                              ' to package management with APT.\n'
                              ' .\n'
                              '  * apt-ftparchive is used to create Packages and other index '
                              'files\n'
                              '    needed to publish an archive of Debian packages\n'
                              '  * apt-sortpkgs is a Packages/Sources file normalizer.',
               'Essential': 'no',
               'Installed-Size': '1087',
               'Maintainer': 'APT Development Team <deity@lists.debian.org>',
               'Multi-Arch': 'no',
               'Priority': 'required',
               'Protected': 'no',
               'Section': 'admin',
               'Source': 'apt',
               'Status': 'install ok installed',
               'Summary': 'package management related utility programs',
               'Version': '3.0.4'},
 'base-files': {'Architecture': 'amd64',
                'Breaks': 'debian-security-support (<< 2019.04.25), initscripts (<< 2.88dsf-13.3), '
                          'sendfile (<< 2.1b.20080616-5.2~)',
                'Conffiles': ' /etc/debian_version 5083b062d604e11d8d155d0a1b80fe49\n'
                             ' /etc/dpkg/origins/debian c47b6815f67ad1aeccb0d4529bd0b990\n'
                             ' /etc/host.conf 4eb63731c9f5e30903ac4fc07a7fe3d6\n'
                             ' /etc/issue d0c7919a5e2641d60400de08201a49e2\n'
                             ' /etc/issue.net 37827eb4e7d268f39255c01fc49b009e\n'
                             ' /etc/update-motd.d/10-uname 9e1b832b7b06f566156e7c9e0548247b',
                'Description': 'Debian base system miscellaneous files\n'
                               ' This package contains the basic filesystem hierarchy of a Debian '
                               'system, and\n'
                               ' several important miscellaneous files, such as '
                               '/etc/debian_version,\n'
                               ' /etc/host.conf, /etc/issue, /etc/motd, /etc/profile, and others,\n'
                               ' and the text of several common licenses in use on Debian systems.',
                'Essential': 'yes',
                'Installed-Size': '500',
                'Maintainer': 'Santiago Vila <sanvila@debian.org>',
                'Multi-Arch': 'foreign',
                'Pre-Depends': 'awk',
                'Priority': 'required',
                'Protected': 'no',
                'Provides': 'base, usr-is-merged',
                'Replaces': 'base, dpkg (<= 1.15.0), miscutils',
                'Section': 'admin',
                'Status': 'install ok installed',
                'Summary': 'Debian base system miscellaneous files',
                'Version': '13.8+deb13u8'},
 'base-passwd': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.34), libdebconfclient0 (>= 0.145), libselinux1 (>= 3.1~)',
                 'Description': 'Debian base system master password and group files\n'
                                ' These are the canonical master copies of the user database '
                                'files\n'
                                ' (/etc/passwd and /etc/group), containing the Debian-allocated '
                                'user and\n'
                                ' group IDs. The update-passwd tool is provided to keep the system '
                                'databases\n'
                                ' synchronized with these master files.',
                 'Essential': 'yes',
                 'Installed-Size': '272',
                 'Maintainer': 'Shadow package maintainers '
                               '<pkg-shadow-devel@lists.alioth.debian.org>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'required',
                 'Protected': 'no',
                 'Recommends': 'debconf (>= 0.5) | debconf-2.0',
                 'Replaces': 'base',
                 'Section': 'admin',
                 'Status': 'install ok installed',
                 'Summary': 'Debian base system master password and group files',
                 'Version': '3.6.7'},
 'bash': {'Architecture': 'amd64',
          'Conffiles': ' /etc/bash.bashrc 72d453119aaa1e96c7c8a7a8fedcf582\n'
                       ' /etc/skel/.bash_logout 22bfb8c1dd94b5f3813a2b25da67463f\n'
                       ' /etc/skel/.bashrc ee35a240758f374832e809ae0ea4883a\n'
                       ' /etc/skel/.profile f4e81ade7d6f9fb342541152d08e7a97',
          'Depends': 'base-files (>= 2.1.12), debianutils (>= 5.6-0.1)',
          'Description': 'GNU Bourne Again SHell\n'
                         ' Bash is an sh-compatible command language interpreter that executes\n'
                         ' commands read from the standard input or from a file.  Bash also\n'
                         ' incorporates useful features from the Korn and C shells (ksh and csh).\n'
                         ' .\n'
                         ' Bash is ultimately intended to be a conformant implementation of the\n'
                         ' IEEE POSIX Shell and Tools specification (IEEE Working Group 1003.2).\n'
                         ' .\n'
                         ' The Programmable Completion Code, by Ian Macdonald, is now found in\n'
                         ' the bash-completion package.',
          'Essential': 'yes',
          'Homepage': 'http://tiswww.case.edu/php/chet/bash/bashtop.html',
          'Installed-Size': '7196',
          'Maintainer': 'Matthias Klose <doko@debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'libc6 (>= 2.38), libtinfo6 (>= 6)',
          'Priority': 'required',
          'Protected': 'no',
          'Recommends': 'bash-completion',
          'Section': 'shells',
          'Source': 'bash (5.2.37-2)',
          'Status': 'install ok installed',
          'Suggests': 'bash-doc',
          'Summary': 'GNU Bourne Again SHell',
          'Version': '5.2.37-2+b10'},
 'bash-completion': {'Architecture': 'all',
                     'Conffiles': ' /etc/bash_completion a81b3f1cb197219b815942f4fc7fa94e\n'
                                  ' /etc/bash_completion.d/000_bash_completion_compat.bash '
                                  '3834d4b9bcbc9a8bdb847f1a6727ae7a\n'
                                  ' /etc/profile.d/bash_completion.sh '
                                  '3593c6b58d5ede41aedc83dff04c35f7',
                     'Description': 'programmable completion for the bash shell\n'
                                    " bash completion extends bash's standard completion behavior "
                                    'to achieve\n'
                                    ' complex command lines with just a few keystrokes.  This '
                                    'project was\n'
                                    ' conceived to produce programmable completion routines for '
                                    'the most\n'
                                    ' common Linux/UNIX commands, reducing the amount of typing '
                                    'sysadmins\n'
                                    ' and programmers need to do on a daily basis.',
                     'Essential': 'no',
                     'Homepage': 'https://github.com/scop/bash-completion',
                     'Installed-Size': '1952',
                     'Maintainer': 'Gabriel F. T. Gomes <gabriel@debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'standard',
                     'Protected': 'no',
                     'Provides': 'dh-sequence-bash-completion',
                     'Section': 'shells',
                     'Status': 'install ok installed',
                     'Summary': 'programmable completion for the bash shell',
                     'Version': '1:2.16.0-7'},
 'bind9-host': {'Architecture': 'amd64',
                'Breaks': 'bind-host (<< 1:9.13.6~)',
                'Depends': 'bind9-libs (= 1:9.20.30-1~deb13u1), libc6 (>= 2.38), libidn2-0 (>= '
                           '2.0.0)',
                'Description': 'DNS Lookup Utility\n'
                               " This package provides the 'host' DNS lookup utility in the form "
                               'that\n'
                               ' is bundled with the BIND 9 sources.',
                'Essential': 'no',
                'Homepage': 'https://www.isc.org/downloads/bind/',
                'Installed-Size': '141',
                'Maintainer': 'Debian DNS Team <team+dns@tracker.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'standard',
                'Protected': 'no',
                'Provides': 'host',
                'Replaces': 'bind-host (<< 1:9.13.6~)',
                'Section': 'net',
                'Source': 'bind9',
                'Status': 'install ok installed',
                'Summary': 'DNS Lookup Utility',
                'Version': '1:9.20.30-1~deb13u1'},
 'bind9-libs': {'Architecture': 'amd64',
                'Breaks': 'bind-libs (<< 1:9.13.6~)',
                'Depends': 'libc6 (>= 2.38), libfstrm0 (>= 0.2.0), libgssapi-krb5-2 (>= 1.17), '
                           'libjemalloc2 (>= 4.0.0), libjson-c5 (>= 0.15), libkrb5-3 (>= '
                           '1.6.dfsg.2), liblmdb0 (>= 0.9.7), libmaxminddb0 (>= 1.3.0), '
                           'libnghttp2-14 (>= 1.12.0), libprotobuf-c1 (>= 1.0.1), libssl3t64 (>= '
                           '3.4.0), liburcu8t64 (>= 0.13.0), libuv1t64 (>= 1.38.0), libxml2 (>= '
                           '2.7.4), zlib1g (>= 1:1.1.4)',
                'Description': 'Shared Libraries used by BIND 9\n'
                               ' The Berkeley Internet Name Domain (BIND 9) implements an Internet '
                               'domain\n'
                               ' name server.  BIND 9 is the most widely-used name server software '
                               'on the\n'
                               ' Internet, and is supported by the Internet Software Consortium, '
                               'www.isc.org.\n'
                               ' .\n'
                               ' This package contains a bundle of shared libraries used by BIND '
                               '9.',
                'Essential': 'no',
                'Homepage': 'https://www.isc.org/downloads/bind/',
                'Installed-Size': '3649',
                'Maintainer': 'Debian DNS Team <team+dns@tracker.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'standard',
                'Protected': 'no',
                'Replaces': 'bind-libs (<< 1:9.13.6~)',
                'Section': 'libs',
                'Source': 'bind9',
                'Status': 'install ok installed',
                'Summary': 'Shared Libraries used by BIND 9',
                'Version': '1:9.20.30-1~deb13u1'},
 'bsdextrautils': {'Architecture': 'amd64',
                   'Breaks': 'bsdmainutils (<< 12.1.3)',
                   'Depends': 'libc6 (>= 2.38), libsmartcols1 (= 2.41.5-0+deb13u1), libtinfo6 (>= '
                              '6)',
                   'Description': 'extra utilities from 4.4BSD-Lite\n'
                                  ' This package contains some extra BSD utilities: col, colcrt, '
                                  'colrm, column,\n'
                                  ' hd, hexdump, look, ul.\n'
                                  ' Other BSD utilities are provided by bsdutils and calendar.',
                   'Essential': 'no',
                   'Homepage': 'https://github.com/util-linux/util-linux',
                   'Installed-Size': '339',
                   'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
                   'Multi-Arch': 'foreign',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Replaces': 'bsdmainutils (<< 12.1.3)',
                   'Section': 'utils',
                   'Source': 'util-linux',
                   'Status': 'install ok installed',
                   'Summary': 'extra utilities from 4.4BSD-Lite',
                   'Version': '2.41.5-0+deb13u1'},
 'bsdutils': {'Architecture': 'amd64',
              'Description': 'basic utilities from 4.4BSD-Lite\n'
                             ' This package contains the bare minimum of BSD utilities needed for '
                             'a Debian\n'
                             ' system: logger, renice, script, scriptlive, scriptreplay and wall. '
                             'The\n'
                             ' remaining standard BSD utilities are provided by bsdextrautils.',
              'Essential': 'yes',
              'Homepage': 'https://github.com/util-linux/util-linux',
              'Installed-Size': '401',
              'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
              'Multi-Arch': 'foreign',
              'Pre-Depends': 'libc6 (>= 2.38), libsystemd0 (>= 254)',
              'Priority': 'required',
              'Protected': 'no',
              'Recommends': 'bsdextrautils',
              'Section': 'utils',
              'Source': 'util-linux (2.41.5-0+deb13u1)',
              'Status': 'install ok installed',
              'Summary': 'basic utilities from 4.4BSD-Lite',
              'Version': '1:2.41.5-0+deb13u1'},
 'btop': {'Architecture': 'amd64',
          'Depends': 'libc6 (>= 2.38), libgcc-s1 (>= 3.3.1), libstdc++6 (>= 13.1)',
          'Description': 'Modern and colorful command line resource monitor that shows usage and '
                         'stats\n'
                         ' btop is a modern and colorful command line resource monitor that shows\n'
                         ' usage and stats for processor, memory, disks, network and processes.\n'
                         ' btop features:\n'
                         '  - Easy to use, with a game inspired menu system.\n'
                         '  - Full mouse support, all buttons with a highlighted key is clickable\n'
                         '  and mouse scroll works in process list and menu boxes.\n'
                         '  - Fast and responsive UI with UP, DOWN keys process selection.\n'
                         '  - Function for showing detailed stats for selected process.\n'
                         '  - Ability to filter processes.\n'
                         '  - Easy switching between sorting options.\n'
                         '  - Tree view of processes.\n'
                         '  - Send any signal to selected process.\n'
                         '  - UI menu for changing all config file options.\n'
                         '  - Auto scaling graph for network usage.\n'
                         '  - Shows IO activity and speeds for disks\n'
                         '  - Battery meter\n'
                         '  - Selectable symbols for the graphs\n'
                         '  - Custom presets\n'
                         '  - And more...\n'
                         '  btop is written in C++ and is continuation of bashtop and bpytop.',
          'Essential': 'no',
          'Homepage': 'https://github.com/aristocratos/btop',
          'Installed-Size': '1609',
          'Maintainer': 'Marius Gripsgard <mariogrip@debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'optional',
          'Protected': 'no',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Summary': 'Modern and colorful command line resource monitor that shows usage and stats',
          'Version': '1.3.2-0.1'},
 'bzip2': {'Architecture': 'amd64',
           'Depends': 'libbz2-1.0 (= 1.0.8-6), libc6 (>= 2.34)',
           'Description': 'high-quality block-sorting file compressor - utilities\n'
                          ' bzip2 is a freely available, patent free, data compressor.\n'
                          ' .\n'
                          ' bzip2 compresses files using the Burrows-Wheeler block-sorting text\n'
                          ' compression algorithm, and Huffman coding.  Compression is generally\n'
                          ' considerably better than that achieved by more conventional\n'
                          ' LZ77/LZ78-based compressors, and approaches the performance of the '
                          'PPM\n'
                          ' family of statistical compressors.\n'
                          ' .\n'
                          ' The archive file format of bzip2 (.bz2) is incompatible with that of '
                          'its\n'
                          ' predecessor, bzip (.bz).',
           'Essential': 'no',
           'Homepage': 'https://sourceware.org/bzip2/',
           'Installed-Size': '113',
           'Maintainer': 'Anibal Monsalve Salazar <anibal@debian.org>',
           'Multi-Arch': 'foreign',
           'Priority': 'standard',
           'Protected': 'no',
           'Replaces': 'libbz2 (<< 0.9.5d-3)',
           'Section': 'utils',
           'Status': 'install ok installed',
           'Suggests': 'bzip2-doc',
           'Summary': 'high-quality block-sorting file compressor - utilities',
           'Version': '1.0.8-6'},
 'ca-certificates': {'Architecture': 'all',
                     'Breaks': 'ca-certificates-java (<< 20121112+nmu1)',
                     'Depends': 'openssl (>= 1.1.1), debconf (>= 0.5) | debconf-2.0',
                     'Description': 'Common CA certificates\n'
                                    " Contains the certificate authorities shipped with Mozilla's "
                                    'browser to allow\n'
                                    ' SSL-based applications to check for the authenticity of SSL '
                                    'connections.\n'
                                    ' .\n'
                                    ' Please note that Debian can neither confirm nor deny whether '
                                    'the\n'
                                    ' certificate authorities whose certificates are included in '
                                    'this package\n'
                                    ' have in any way been audited for trustworthiness or RFC 3647 '
                                    'compliance.\n'
                                    ' Full responsibility to assess them belongs to the local '
                                    'system\n'
                                    ' administrator.',
                     'Essential': 'no',
                     'Installed-Size': '387',
                     'Maintainer': 'Julien Cristau <jcristau@debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'standard',
                     'Protected': 'no',
                     'Section': 'misc',
                     'Status': 'install ok installed',
                     'Summary': 'Common CA certificates',
                     'Version': '20250419+deb13u1'},
 'cloud-guest-utils': {'Architecture': 'all',
                       'Depends': 'e2fsprogs, fdisk, python3:any',
                       'Description': 'cloud guest utilities\n'
                                      ' This package contains programs useful inside cloud '
                                      'instance.\n'
                                      " It contains 'growpart' for resizing a partition during "
                                      'boot, which is normally\n'
                                      ' done with the aid of cloud-init.',
                       'Essential': 'no',
                       'Homepage': 'https://launchpad.net/cloud-utils',
                       'Installed-Size': '71',
                       'Maintainer': 'Debian Cloud Team <debian-cloud@lists.debian.org>',
                       'Multi-Arch': 'foreign',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Recommends': 'gdisk',
                       'Section': 'admin',
                       'Source': 'cloud-utils',
                       'Status': 'install ok installed',
                       'Suggests': 'cloud-init',
                       'Summary': 'cloud guest utilities',
                       'Version': '0.33-1'},
 'cloud-image-utils': {'Architecture': 'all',
                       'Depends': 'ca-certificates, e2fsprogs, file, genisoimage, qemu-utils, '
                                  'wget, python3:any',
                       'Description': 'cloud image management utilities\n'
                                      ' This package provides a useful set of utilities for '
                                      'working with cloud\n'
                                      ' images.  It contains tools to help in modifying cloud '
                                      'images, running, and\n'
                                      ' querying data related to cloud-images.',
                       'Essential': 'no',
                       'Homepage': 'https://launchpad.net/cloud-utils',
                       'Installed-Size': '66',
                       'Maintainer': 'Debian Cloud Team <debian-cloud@lists.debian.org>',
                       'Multi-Arch': 'no',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Recommends': 'distro-info',
                       'Section': 'admin',
                       'Source': 'cloud-utils',
                       'Status': 'install ok installed',
                       'Suggests': 'mtools',
                       'Summary': 'cloud image management utilities',
                       'Version': '0.33-1'},
 'cloud-init': {'Architecture': 'all',
                'Conffiles': ' /etc/cloud/cloud.cfg 2cce71be45160aaa4994cd5d59bc6d1d\n'
                             ' /etc/cloud/cloud.cfg.d/05_logging.cfg '
                             'a7649f3a7332b9e9e0511dfa195d0212\n'
                             ' /etc/cloud/cloud.cfg.d/README f5175bd4df5c37ce781f93d20f59561a\n'
                             ' /etc/cloud/templates/chef_client.rb.tmpl '
                             'a0844ddc9a42776d41a03d62d10ea139\n'
                             ' /etc/cloud/templates/chrony.conf.almalinux.tmpl '
                             '2b0c99a31899253b34b47bd268f71fb4\n'
                             ' /etc/cloud/templates/chrony.conf.alpine.tmpl '
                             '21bb9d935203b2c6b6e48e9bc1f19edf\n'
                             ' /etc/cloud/templates/chrony.conf.centos.tmpl '
                             '2b0c99a31899253b34b47bd268f71fb4\n'
                             ' /etc/cloud/templates/chrony.conf.cloudlinux.tmpl '
                             '2b0c99a31899253b34b47bd268f71fb4\n'
                             ' /etc/cloud/templates/chrony.conf.cos.tmpl '
                             '2e9b606515d8ff657da32ae0f4ccdac1\n'
                             ' /etc/cloud/templates/chrony.conf.debian.tmpl '
                             '4c8532b3e1eebdb394c3ba55023ad823\n'
                             ' /etc/cloud/templates/chrony.conf.fedora.tmpl '
                             'dc525caa704a06d4ba2bcd5cdb7b62b4\n'
                             ' /etc/cloud/templates/chrony.conf.freebsd.tmpl '
                             'ff57b67c379e6c79ed04a56b8a254720\n'
                             ' /etc/cloud/templates/chrony.conf.opensuse-leap.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.opensuse-microos.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.opensuse-tumbleweed.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.opensuse.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.photon.tmpl '
                             'dc525caa704a06d4ba2bcd5cdb7b62b4\n'
                             ' /etc/cloud/templates/chrony.conf.rhel.tmpl '
                             '2b0c99a31899253b34b47bd268f71fb4\n'
                             ' /etc/cloud/templates/chrony.conf.rocky.tmpl '
                             '2b0c99a31899253b34b47bd268f71fb4\n'
                             ' /etc/cloud/templates/chrony.conf.sle-micro.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.sle_hpc.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.sles.tmpl '
                             '6528e9df5f2d117578155200e5a95372\n'
                             ' /etc/cloud/templates/chrony.conf.ubuntu.tmpl '
                             '981b6e81533cbfe2011a72cf83f0f858\n'
                             ' /etc/cloud/templates/hosts.alpine.tmpl '
                             'ebd6639b19c7cad09a9d26cc3f0e87fb\n'
                             ' /etc/cloud/templates/hosts.aosc.tmpl '
                             '52a0f0b61020f43501fb2df8e4d43d78\n'
                             ' /etc/cloud/templates/hosts.arch.tmpl '
                             '8721e41953e3d91348b3bb9a17208c1a\n'
                             ' /etc/cloud/templates/hosts.azurelinux.tmpl '
                             '8b32f0f7bec51a9b38038afc3cb30174\n'
                             ' /etc/cloud/templates/hosts.debian.tmpl '
                             '941773df489d046d87ae491c3c95d8ec\n'
                             ' /etc/cloud/templates/hosts.freebsd.tmpl '
                             'b93d8b13209900227fd7e1731ae23b0c\n'
                             ' /etc/cloud/templates/hosts.gentoo.tmpl '
                             'de3df962ed420b5fa8ad0b338b8f262b\n'
                             ' /etc/cloud/templates/hosts.mariner.tmpl '
                             'efe7d77432bb8a0726cd67c248c5d824\n'
                             ' /etc/cloud/templates/hosts.photon.tmpl '
                             '236edf211d757237c91834a5316dd083\n'
                             ' /etc/cloud/templates/hosts.redhat.tmpl '
                             'bd5a1edd50c1d8b27c5f51ed44040c19\n'
                             ' /etc/cloud/templates/hosts.suse.tmpl '
                             '7a535f28d538e6bccaaa4dd7b9dd13c8\n'
                             ' /etc/cloud/templates/ntp.conf.almalinux.tmpl '
                             'ede6809854d8767251e947d425f47eb3\n'
                             ' /etc/cloud/templates/ntp.conf.alpine.tmpl '
                             '72ab2dadd37b2afb1bfd7a002c30bdae\n'
                             ' /etc/cloud/templates/ntp.conf.cloudlinux.tmpl '
                             'ede6809854d8767251e947d425f47eb3\n'
                             ' /etc/cloud/templates/ntp.conf.debian.tmpl '
                             'ffffa430eb391dc04f3b732b31c830dc\n'
                             ' /etc/cloud/templates/ntp.conf.fedora.tmpl '
                             '0af38f6ab6df1b9cb007fc4a3bda7d76\n'
                             ' /etc/cloud/templates/ntp.conf.freebsd.tmpl '
                             '890f9f7536d187ed40a009f9ccd7011d\n'
                             ' /etc/cloud/templates/ntp.conf.opensuse.tmpl '
                             'c0e6d499119291d838478c1fcf69b7d8\n'
                             ' /etc/cloud/templates/ntp.conf.photon.tmpl '
                             'ede6809854d8767251e947d425f47eb3\n'
                             ' /etc/cloud/templates/ntp.conf.rhel.tmpl '
                             '768aa847ff2bf1ae6972718da754a3f2\n'
                             ' /etc/cloud/templates/ntp.conf.rocky.tmpl '
                             'ede6809854d8767251e947d425f47eb3\n'
                             ' /etc/cloud/templates/ntp.conf.sles.tmpl '
                             'c0e6d499119291d838478c1fcf69b7d8\n'
                             ' /etc/cloud/templates/ntp.conf.ubuntu.tmpl '
                             'c4917fcac8096871f30136d046d2dade\n'
                             ' /etc/cloud/templates/ntpd.conf.openbsd.tmpl '
                             '71f53f45ca254d2abd3b48a17879b1d5\n'
                             ' /etc/cloud/templates/resolv.conf.tmpl '
                             'a32413c9f622d5dfa784ef43e3e9e2be\n'
                             ' /etc/cloud/templates/sources.list.debian.deb822.tmpl '
                             '1179d72e4e1ea981968beaaf3740c09e\n'
                             ' /etc/cloud/templates/sources.list.debian.tmpl '
                             'a7e69f77a32f15648cee0423fd1ed2bd\n'
                             ' /etc/cloud/templates/sources.list.ubuntu.deb822.tmpl '
                             '4531340ef6e63ffeda6c35e8cf219bfd\n'
                             ' /etc/cloud/templates/sources.list.ubuntu.tmpl '
                             'd6b118c48d33b72eb035f8c673292923\n'
                             ' /etc/cloud/templates/systemd.resolved.conf.tmpl '
                             'a454bfaea86f3758d0078819985d711c\n'
                             ' /etc/cloud/templates/timesyncd.conf.tmpl '
                             '9c6b3af8058efc219987863f45bb9198\n'
                             ' /etc/init.d/cloud-config a7405b87db8157de1090b8617ad893a4\n'
                             ' /etc/init.d/cloud-final 4e0a881043630da421024ad62d41dabc\n'
                             ' /etc/init.d/cloud-init-local 4c3fb25e0e0052077a86cd6af0d98b0c\n'
                             ' /etc/init.d/cloud-init-main dd06a356e63a1aa6649564d41189c6fd\n'
                             ' /etc/logrotate.d/cloud-init d05104a2bceea6b8132da35dfabef104\n'
                             ' /etc/profile.d/Z99-cloud-locale-test.sh '
                             '723364a6fa4178e87d79419dc15202fd',
                'Conflicts': 'cloud-init-22.4.2, firewalld',
                'Depends': 'eject, fdisk | util-linux (<< 2.29.2-3~), gdisk, dhcpcd-base | udhcpc '
                           '| isc-dhcp-client, locales, lsb-release, netcat-openbsd, procps, '
                           'python3-configobj, python3-jinja2, python3-jsonpatch, '
                           'python3-jsonschema, python3-oauthlib, python3-requests, python3-yaml, '
                           'python3:any',
                'Description': 'initialization system for infrastructure cloud instances\n'
                               ' Cloud-init provides a framework and tool to configure and '
                               'customize virtual\n'
                               ' machine instances for Infrastructure-as-a-Service (IaaS) clouds '
                               'platforms. It\n'
                               ' can for example set a default locale and hostname, generate SSH '
                               'private host\n'
                               ' keys, install SSH public keys for logging into a default account, '
                               'set up\n'
                               ' ephemeral mount points, and run user-provided scripts.\n'
                               ' .\n'
                               ' Various methods are supported for passing data to the instance at '
                               'launch\n'
                               ' time, including the standard interfaces of multiple platforms.',
                'Essential': 'no',
                'Homepage': 'https://launchpad.net/cloud-init',
                'Installed-Size': '3141',
                'Maintainer': 'Debian Cloud Team <debian-cloud@lists.debian.org>',
                'Multi-Arch': 'no',
                'Priority': 'optional',
                'Protected': 'no',
                'Recommends': 'cloud-guest-utils, eatmydata, sudo',
                'Replaces': 'cloud-init-22.4.2',
                'Section': 'admin',
                'Status': 'install ok installed',
                'Suggests': 'btrfs-progs, e2fsprogs, python3-passlib, xfsprogs',
                'Summary': 'initialization system for infrastructure cloud instances',
                'Version': '25.1.4-1+deb13u1'},
 'cloud-initramfs-growroot': {'Architecture': 'all',
                              'Depends': 'cloud-utils (>= 0.26-2~), initramfs-tools, fdisk | '
                                         'util-linux (<< 2.29.2-3~)',
                              'Description': 'automatically resize the root partition on first '
                                             'boot\n'
                                             ' This package adds functionality to an initramfs '
                                             'built by initramfs-tools.\n'
                                             ' When installed, the initramfs will repartition a '
                                             'disk to make the\n'
                                             ' root volume consume all space that follows it.\n'
                                             ' .\n'
                                             ' You most likely do not want this package unless you '
                                             'know what you are\n'
                                             ' doing.  It is primarily interesting in a '
                                             'virtualized environment when\n'
                                             ' a disk can provisioned with a size larger than its '
                                             'original size.\n'
                                             ' In this case, with this package installed, you can '
                                             'automatically use\n'
                                             ' the new space without requiring a reboot to re-read '
                                             'the partition table.',
                              'Essential': 'no',
                              'Homepage': 'https://launchpad.net/cloud-initramfs-tools',
                              'Installed-Size': '21',
                              'Maintainer': 'Debian Cloud <debian-cloud@lists.debian.org>',
                              'Multi-Arch': 'no',
                              'Priority': 'optional',
                              'Protected': 'no',
                              'Section': 'admin',
                              'Source': 'cloud-initramfs-tools',
                              'Status': 'install ok installed',
                              'Summary': 'automatically resize the root partition on first boot',
                              'Version': '0.18.debian14'},
 'cloud-utils': {'Architecture': 'all',
                 'Depends': 'cloud-guest-utils, cloud-image-utils',
                 'Description': 'metapackage for installation of upstream cloud-utils source\n'
                                ' This metapackage will depend on all sub-packages built by the\n'
                                ' upstream cloud-utils source.',
                 'Essential': 'no',
                 'Homepage': 'https://launchpad.net/cloud-utils',
                 'Installed-Size': '20',
                 'Maintainer': 'Debian Cloud Team <debian-cloud@lists.debian.org>',
                 'Multi-Arch': 'no',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'admin',
                 'Status': 'install ok installed',
                 'Summary': 'metapackage for installation of upstream cloud-utils source',
                 'Version': '0.33-1'},
 'coreutils': {'Architecture': 'amd64',
               'Description': 'GNU core utilities\n'
                              ' This package contains the basic file, shell and text manipulation\n'
                              ' utilities which are expected to exist on every operating system.\n'
                              ' .\n'
                              ' Specifically, this package includes:\n'
                              ' arch base64 basename cat chcon chgrp chmod chown chroot cksum comm '
                              'cp\n'
                              ' csplit cut date dd df dir dircolors dirname du echo env expand '
                              'expr\n'
                              ' factor false flock fmt fold groups head hostid id install join '
                              'link ln\n'
                              ' logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl nohup nproc '
                              'numfmt\n'
                              ' od paste pathchk pinky pr printenv printf ptx pwd readlink '
                              'realpath rm\n'
                              ' rmdir runcon sha*sum seq shred sleep sort split stat stty sum sync '
                              'tac\n'
                              ' tail tee test timeout touch tr true truncate tsort tty uname '
                              'unexpand\n'
                              ' uniq unlink users vdir wc who whoami yes',
               'Essential': 'yes',
               'Homepage': 'https://gnu.org/software/coreutils',
               'Installed-Size': '18457',
               'Maintainer': 'Michael Stone <mstone@debian.org>',
               'Multi-Arch': 'foreign',
               'Pre-Depends': 'libacl1 (>= 2.2.23), libattr1 (>= 1:2.4.48), libc6 (>= 2.38), '
                              'libcap2 (>= 1:2.10), libgmp10 (>= 2:6.3.0+dfsg), libselinux1 (>= '
                              '3.1~), libssl3t64 (>= 3.0.0), libsystemd0 (>= 254)',
               'Priority': 'required',
               'Protected': 'no',
               'Section': 'utils',
               'Status': 'install ok installed',
               'Summary': 'GNU core utilities',
               'Version': '9.7-3'},
 'cpio': {'Architecture': 'amd64',
          'Conflicts': 'cpio-mt, mt-st (<< 0.6)',
          'Depends': 'libc6 (>= 2.38)',
          'Description': 'GNU cpio -- a program to manage archives of files\n'
                         ' GNU cpio is a tool for creating and extracting archives, or copying\n'
                         ' files from one place to another.  It handles a number of cpio formats\n'
                         ' as well as reading and writing tar files.',
          'Essential': 'no',
          'Homepage': 'https://www.gnu.org/software/cpio/',
          'Installed-Size': '1197',
          'Maintainer': 'Anibal Monsalve Salazar <anibal@debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'important',
          'Protected': 'no',
          'Replaces': 'cpio-mt',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Suggests': 'libarchive-dev',
          'Summary': 'GNU cpio -- a program to manage archives of files',
          'Version': '2.15+dfsg-2'},
 'cron': {'Architecture': 'amd64',
          'Conffiles': ' /etc/default/cron c3a7b773d9234e1948c5885753bb7c05\n'
                       ' /etc/init.d/cron af02c6044a6166137218843d7556e2fd\n'
                       ' /etc/pam.d/cron 11e788a7f7cd5477b10da2c7fd5ecdf0\n'
                       ' /etc/supercat/spcrc-crontab f4a36df1ac8298dc249f712026bafff8\n'
                       ' /etc/supercat/spcrc-crontab-light ed8b59882050d7de508a1eab088734e9',
          'Conflicts': 'bcron, cronie, systemd-cron',
          'Depends': 'libc6 (>= 2.34), libpam0g (>= 0.99.7.1), libselinux1 (>= 3.1~), '
                     'sensible-utils, libpam-runtime',
          'Description': 'process scheduling daemon\n'
                         ' The cron daemon is a background process that runs particular programs '
                         'at\n'
                         ' particular times (for example, every minute, day, week, or month), as\n'
                         ' specified in a crontab. By default, users may also create crontabs of\n'
                         ' their own so that processes are run on their behalf.\n'
                         ' .\n'
                         ' Output from the commands is usually mailed to the system administrator\n'
                         ' (or to the user in question); you should probably install a mail '
                         'system\n'
                         ' as well so that you can receive these messages.\n'
                         ' .\n'
                         ' This cron package does not provide any system maintenance tasks. Basic\n'
                         ' periodic maintenance tasks are provided by other packages, such\n'
                         ' as checksecurity.',
          'Essential': 'no',
          'Homepage': 'https://ftp.isc.org/isc/cron/',
          'Installed-Size': '249',
          'Maintainer': 'Georges Khaznadar <georgesk@debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'init-system-helpers (>= 1.54~), cron-daemon-common',
          'Priority': 'important',
          'Protected': 'no',
          'Provides': 'cron-daemon',
          'Recommends': 'default-mta | mail-transport-agent',
          'Replaces': 'bcron, cronie, systemd-cron',
          'Section': 'admin',
          'Status': 'install ok installed',
          'Suggests': 'anacron, logrotate, checksecurity, supercat, bat',
          'Summary': 'process scheduling daemon',
          'Version': '3.0pl1-197'},
 'cron-daemon-common': {'Architecture': 'all',
                        'Breaks': 'systemd-cron (<< 1.15.19-5~)',
                        'Conffiles': ' /etc/cron.d/.placeholder e5e12910bf011222160404d7bdb824f2\n'
                                     ' /etc/cron.daily/.placeholder '
                                     'e5e12910bf011222160404d7bdb824f2\n'
                                     ' /etc/cron.hourly/.placeholder '
                                     'e5e12910bf011222160404d7bdb824f2\n'
                                     ' /etc/cron.monthly/.placeholder '
                                     'e5e12910bf011222160404d7bdb824f2\n'
                                     ' /etc/cron.weekly/.placeholder '
                                     'e5e12910bf011222160404d7bdb824f2\n'
                                     ' /etc/cron.yearly/.placeholder '
                                     'e5e12910bf011222160404d7bdb824f2\n'
                                     ' /etc/crontab e34d8e317f0057ea65f179d5b35d699c',
                        'Conflicts': 'bcron (<< 0.11-9.1), cron (<< 3.0pl1-140), cronie (<< '
                                     '1.6.1-5), systemd-cron (<< 1.15.18-1.1)',
                        'Depends': 'systemd | systemd-standalone-sysusers | systemd-sysusers, '
                                   'adduser',
                        'Description': "process scheduling daemon's configuration files\n"
                                       ' The cron daemon is a background process that runs '
                                       'particular programs at\n'
                                       ' particular times (for example, every minute, day, week, '
                                       'or month), as\n'
                                       ' specified in a crontab. By default, users may also create '
                                       'crontabs of\n'
                                       ' their own so that processes are run on their behalf.\n'
                                       ' .\n'
                                       ' This package provides configuration files which must be '
                                       'there to\n'
                                       ' define scheduled process sets.',
                        'Essential': 'no',
                        'Homepage': 'https://ftp.isc.org/isc/cron/',
                        'Installed-Size': '56',
                        'Maintainer': 'Georges Khaznadar <georgesk@debian.org>',
                        'Multi-Arch': 'foreign',
                        'Priority': 'important',
                        'Protected': 'no',
                        'Replaces': 'bcron (<< 0.11-9.1), cron (<< 3.0pl1-140), cronie (<< '
                                    '1.6.1-5), systemd-cron (<< 1.15.18-1.1)',
                        'Section': 'admin',
                        'Source': 'cron',
                        'Status': 'install ok installed',
                        'Summary': "process scheduling daemon's configuration files",
                        'Version': '3.0pl1-197'},
 'curl': {'Architecture': 'amd64',
          'Depends': 'libc6 (>= 2.34), libcurl4t64 (= 8.14.1-2+deb13u7), zlib1g (>= 1:1.1.4)',
          'Description': 'command line tool for transferring data with URL syntax\n'
                         ' curl is a command line tool for transferring data with URL syntax, '
                         'supporting\n'
                         ' DICT, FILE, FTP, FTPS, GOPHER, HTTP, HTTPS, IMAP, IMAPS, LDAP, LDAPS, '
                         'POP3,\n'
                         ' POP3S, RTMP, RTSP, SCP, SFTP, SMTP, SMTPS, TELNET and TFTP.\n'
                         ' .\n'
                         ' curl supports SSL certificates, HTTP POST, HTTP PUT, FTP uploading, '
                         'HTTP form\n'
                         ' based upload, proxies, cookies, user+password authentication (Basic, '
                         'Digest,\n'
                         ' NTLM, Negotiate, kerberos...), file transfer resume, proxy tunneling '
                         'and a\n'
                         ' busload of other useful tricks.',
          'Essential': 'no',
          'Homepage': 'https://curl.se/',
          'Installed-Size': '495',
          'Maintainer': 'Debian Curl Maintainers <team+curl@tracker.debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'optional',
          'Protected': 'no',
          'Recommends': 'bash-completion',
          'Section': 'web',
          'Status': 'install ok installed',
          'Summary': 'command line tool for transferring data with URL syntax',
          'Version': '8.14.1-2+deb13u7'},
 'dash': {'Architecture': 'amd64',
          'Depends': 'debianutils (>= 5.6-0.1)',
          'Description': 'POSIX-compliant shell\n'
                         ' The Debian Almquist Shell (dash) is a POSIX-compliant shell derived\n'
                         ' from ash.\n'
                         ' .\n'
                         ' Since it executes scripts faster than bash, and has fewer library\n'
                         ' dependencies (making it more robust against software or hardware\n'
                         ' failures), it is used as the default system shell on Debian systems.',
          'Essential': 'yes',
          'Homepage': 'http://gondor.apana.org.au/~herbert/dash/',
          'Installed-Size': '207',
          'Maintainer': 'Andrej Shadura <andrewsh@debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'libc6 (>= 2.38)',
          'Priority': 'required',
          'Protected': 'no',
          'Section': 'shells',
          'Status': 'install ok installed',
          'Summary': 'POSIX-compliant shell',
          'Version': '0.5.12-12'},
 'dbus': {'Architecture': 'amd64',
          'Conffiles': ' /etc/default/dbus 0d0f25a2f993509c857eb262f6e22015\n'
                       ' /etc/init.d/dbus d78b20b35de983cf6f1475dcf8cb21a1',
          'Depends': 'dbus-bin (= 1.16.2-2), dbus-daemon (= 1.16.2-2), dbus-system-bus-common (>= '
                     '1.16.2-2), base-files (>= 13.4~), libc6 (>= 2.34), libdbus-1-3 (= 1.16.2-2), '
                     'libexpat1 (>= 2.1~beta3), libsystemd0',
          'Description': 'simple interprocess messaging system (system message bus)\n'
                         ' D-Bus is a message bus, used for sending messages between '
                         'applications.\n'
                         ' Conceptually, it fits somewhere in between raw sockets and CORBA in\n'
                         ' terms of complexity.\n'
                         ' .\n'
                         ' D-Bus supports broadcast messages, asynchronous messages (thus\n'
                         ' decreasing latency), authentication, and more. It is designed to be\n'
                         ' low-overhead; messages are sent using a binary protocol, not using\n'
                         ' XML. D-Bus also supports a method call mapping for its messages, but\n'
                         ' it is not required; this makes using the system quite simple.\n'
                         ' .\n'
                         ' It comes with several bindings, including GLib, Python, Qt and Java.\n'
                         ' .\n'
                         ' This package provides a fully-functional D-Bus system bus with '
                         'activation\n'
                         ' support, used for communication between system services, and depends '
                         'on\n'
                         ' most of the other components of the reference implementation of D-Bus.\n'
                         ' .\n'
                         ' To provide a complete D-Bus session bus, install one of the packages\n'
                         ' that implement the dbus-session-bus virtual package, such as\n'
                         ' dbus-user-session. The recommended implementation is indicated by\n'
                         ' the default-dbus-session-bus virtual package.',
          'Essential': 'no',
          'Homepage': 'https://dbus.freedesktop.org/',
          'Installed-Size': '154',
          'Maintainer': 'Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'init-system-helpers (>= 1.54~)',
          'Priority': 'standard',
          'Protected': 'no',
          'Provides': 'dbus-system-bus (= 1.16.2-2), default-dbus-system-bus',
          'Section': 'admin',
          'Status': 'install ok installed',
          'Suggests': 'default-dbus-session-bus | dbus-session-bus',
          'Summary': 'simple interprocess messaging system (system message bus)',
          'Version': '1.16.2-2'},
 'dbus-bin': {'Architecture': 'amd64',
              'Breaks': 'dbus (<< 1.13.18-2~)',
              'Depends': 'libc6 (>= 2.38), libdbus-1-3 (= 1.16.2-2)',
              'Description': 'simple interprocess messaging system (command line utilities)\n'
                             ' D-Bus is a message bus, used for sending messages between '
                             'applications.\n'
                             ' Conceptually, it fits somewhere in between raw sockets and CORBA '
                             'in\n'
                             ' terms of complexity.\n'
                             ' .\n'
                             ' This package contains the D-Bus command-line utilities such as '
                             'dbus-send\n'
                             ' and dbus-monitor.',
              'Essential': 'no',
              'Homepage': 'https://dbus.freedesktop.org/',
              'Installed-Size': '190',
              'Maintainer': 'Utopia Maintenance Team '
                            '<pkg-utopia-maintainers@lists.alioth.debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'optional',
              'Protected': 'no',
              'Replaces': 'dbus (<< 1.13.18-2~)',
              'Section': 'admin',
              'Source': 'dbus',
              'Status': 'install ok installed',
              'Summary': 'simple interprocess messaging system (command line utilities)',
              'Version': '1.16.2-2'},
 'dbus-daemon': {'Architecture': 'amd64',
                 'Breaks': 'dbus (<< 1.13.18-2~)',
                 'Depends': 'dbus-bin (= 1.16.2-2), dbus-session-bus-common (>= 1.16.2-2), '
                            'libapparmor1 (>= 2.8.94), libaudit1 (>= 1:2.2.1), libc6 (>= 2.34), '
                            'libcap-ng0 (>= 0.7.9), libdbus-1-3 (= 1.16.2-2), libexpat1 (>= '
                            '2.1~beta3), libselinux1 (>= 3.1~), libsystemd0',
                 'Description': 'simple interprocess messaging system (reference message bus)\n'
                                ' D-Bus is a message bus, used for sending messages between '
                                'applications.\n'
                                ' Conceptually, it fits somewhere in between raw sockets and CORBA '
                                'in\n'
                                ' terms of complexity.\n'
                                ' .\n'
                                ' This package contains dbus-daemon, the reference implementation '
                                'of a\n'
                                ' D-Bus message bus, and dbus-run-session, a utility to start a '
                                'temporary\n'
                                ' session dbus-daemon in a constrained environment or for '
                                'automated tests.\n'
                                ' .\n'
                                ' To provide a complete D-Bus session bus, install one of the '
                                'packages\n'
                                ' that implement the dbus-session-bus virtual package, such as\n'
                                ' dbus-user-session. The recommended implementation is indicated '
                                'by\n'
                                ' the default-dbus-session-bus virtual package.',
                 'Essential': 'no',
                 'Homepage': 'https://dbus.freedesktop.org/',
                 'Installed-Size': '352',
                 'Maintainer': 'Utopia Maintenance Team '
                               '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Replaces': 'dbus (<< 1.13.18-2~)',
                 'Section': 'admin',
                 'Source': 'dbus',
                 'Status': 'install ok installed',
                 'Summary': 'simple interprocess messaging system (reference message bus)',
                 'Version': '1.16.2-2'},
 'dbus-session-bus-common': {'Architecture': 'all',
                             'Breaks': 'dbus (<< 1.13.18-2~)',
                             'Description': 'simple interprocess messaging system (session bus '
                                            'configuration)\n'
                                            ' D-Bus is a message bus, used for sending messages '
                                            'between applications.\n'
                                            ' Conceptually, it fits somewhere in between raw '
                                            'sockets and CORBA in\n'
                                            ' terms of complexity.\n'
                                            ' .\n'
                                            ' This package contains the configuration files '
                                            'defining the behaviour of\n'
                                            ' the D-Bus session bus, used for applications and '
                                            'per-user services.\n'
                                            ' These are used by the reference implementation in '
                                            'the dbus package,\n'
                                            ' and by the reimplementation in the dbus-broker '
                                            'package.\n'
                                            ' .\n'
                                            ' To provide a complete D-Bus session bus, install one '
                                            'of the packages\n'
                                            ' that implement the dbus-session-bus virtual package, '
                                            'such as\n'
                                            ' dbus-user-session. The recommended implementation is '
                                            'indicated by\n'
                                            ' the default-dbus-session-bus virtual package.',
                             'Essential': 'no',
                             'Homepage': 'https://dbus.freedesktop.org/',
                             'Installed-Size': '80',
                             'Maintainer': 'Utopia Maintenance Team '
                                           '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                             'Multi-Arch': 'foreign',
                             'Priority': 'optional',
                             'Protected': 'no',
                             'Replaces': 'dbus (<< 1.13.18-2~)',
                             'Section': 'admin',
                             'Source': 'dbus',
                             'Status': 'install ok installed',
                             'Summary': 'simple interprocess messaging system (session bus '
                                        'configuration)',
                             'Version': '1.16.2-2'},
 'dbus-system-bus-common': {'Architecture': 'all',
                            'Breaks': 'dbus (<< 1.13.18-2~)',
                            'Depends': 'adduser (>= 3.130) | systemd-sysusers',
                            'Description': 'simple interprocess messaging system (system bus '
                                           'configuration)\n'
                                           ' D-Bus is a message bus, used for sending messages '
                                           'between applications.\n'
                                           ' Conceptually, it fits somewhere in between raw '
                                           'sockets and CORBA in\n'
                                           ' terms of complexity.\n'
                                           ' .\n'
                                           ' This package contains the configuration files '
                                           'defining the behaviour of\n'
                                           ' the D-Bus system bus, used for system services such '
                                           'as networking and\n'
                                           ' storage management services. It is also responsible '
                                           'for creating the\n'
                                           " 'messagebus' system user account used to run the "
                                           'system bus.\n'
                                           ' These are used by the reference implementation in the '
                                           'dbus package,\n'
                                           ' and by the reimplementation in the dbus-broker '
                                           'package.\n'
                                           ' .\n'
                                           ' To provide a complete D-Bus system bus, install one '
                                           'of the packages\n'
                                           ' that implement the dbus-system-bus virtual package, '
                                           'such as dbus.\n'
                                           ' The recommended implementation is indicated by the '
                                           'default-dbus-system-bus\n'
                                           ' virtual package.',
                            'Essential': 'no',
                            'Homepage': 'https://dbus.freedesktop.org/',
                            'Installed-Size': '91',
                            'Maintainer': 'Utopia Maintenance Team '
                                          '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                            'Multi-Arch': 'foreign',
                            'Priority': 'optional',
                            'Protected': 'no',
                            'Replaces': 'dbus (<< 1.13.18-2~)',
                            'Section': 'admin',
                            'Source': 'dbus',
                            'Status': 'install ok installed',
                            'Summary': 'simple interprocess messaging system (system bus '
                                       'configuration)',
                            'Version': '1.16.2-2'},
 'debconf': {'Architecture': 'all',
             'Conffiles': ' /etc/apt/apt.conf.d/70debconf 7e9d09d5801a42b4926b736b8eeabb73\n'
                          ' /etc/debconf.conf 1cd82ead5651f0753b1ff6d9b31bd235',
             'Conflicts': 'debconf-tiny, whiptail-utf8 (<= 0.50.17-13)',
             'Description': 'Debian configuration management system\n'
                            ' Debconf is a configuration management system for debian packages. '
                            'Packages\n'
                            ' use Debconf to ask questions when they are installed.',
             'Essential': 'no',
             'Installed-Size': '497',
             'Maintainer': 'Debconf Developers <debconf-devel@lists.alioth.debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'required',
             'Protected': 'no',
             'Provides': 'debconf-2.0',
             'Recommends': 'apt (>= 2.9.11~) | apt-utils, debconf-i18n',
             'Replaces': 'debconf-tiny',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Suggests': 'debconf-doc, debconf-kde-helper, debconf-utils, libgtk3-perl, '
                         'libnet-ldap-perl, libterm-readline-gnu-perl, perl, whiptail | dialog',
             'Summary': 'Debian configuration management system',
             'Version': '1.5.91'},
 'debian-archive-keyring': {'Architecture': 'all',
                            'Conffiles': ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc '
                                         '55eec060916a9d4a0db7560ab4d7bdce\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc '
                                         'bec0a1224f667bcd1e231b874db9bc4f\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc '
                                         'fac2ec9faba2c2d82c70a6e2805c5b79\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc '
                                         '1f30ce1ba8532d523017acb1a69c106a\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc '
                                         '9fbe7b0d8ebb38e240aeec6b0830ac7b\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc '
                                         '85a4c0e5c747a38509b33562d4c950be\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-trixie-automatic.asc '
                                         '556202307f6f23e343c1ba12790507be\n'
                                         ' '
                                         '/etc/apt/trusted.gpg.d/debian-archive-trixie-security-automatic.asc '
                                         'f421db9e00d9a98c66c396b2a210f52c\n'
                                         ' /etc/apt/trusted.gpg.d/debian-archive-trixie-stable.asc '
                                         '91c5c0b4f6878239622087c64866c909',
                            'Description': 'OpenPGP archive certificates of the Debian archive\n'
                                           ' The Debian project digitally signs its Release files. '
                                           'This package\n'
                                           ' contains the archive certificates used for that.',
                            'Essential': 'no',
                            'Installed-Size': '302',
                            'Maintainer': 'Debian Release Team <packages@release.debian.org>',
                            'Multi-Arch': 'foreign',
                            'Priority': 'important',
                            'Protected': 'no',
                            'Section': 'misc',
                            'Status': 'install ok installed',
                            'Summary': 'OpenPGP archive certificates of the Debian archive',
                            'Version': '2025.1'},
 'debianutils': {'Architecture': 'amd64',
                 'Breaks': 'ifupdown (<< 0.8.36+nmu1), printer-driver-pnm2ppa (<< 1.13-12), '
                           'x11-common (<< 1:7.7+23~)',
                 'Description': 'Miscellaneous utilities specific to Debian\n'
                                ' This package provides a number of small utilities which are '
                                'used\n'
                                ' primarily by the installation scripts of Debian packages, '
                                'although\n'
                                ' you may use them directly.\n'
                                ' .\n'
                                ' The specific utilities included are:\n'
                                ' add-shell installkernel ischroot remove-shell run-parts savelog\n'
                                ' update-shells which',
                 'Essential': 'yes',
                 'Installed-Size': '225',
                 'Maintainer': 'Ileana Dumitrescu <ileanadumitrescu95@gmail.com>',
                 'Multi-Arch': 'foreign',
                 'Pre-Depends': 'libc6 (>= 2.38)',
                 'Priority': 'required',
                 'Protected': 'no',
                 'Section': 'utils',
                 'Status': 'install ok installed',
                 'Summary': 'Miscellaneous utilities specific to Debian',
                 'Version': '5.23.2'},
 'dhcpcd-base': {'Architecture': 'amd64',
                 'Breaks': 'dhcpcd5 (<< 1:10.1.0-11+deb13u5~)',
                 'Conffiles': ' /etc/dhcpcd.conf f6e072abd48f0991cd9a817a08ffa9ca',
                 'Depends': 'adduser, libc6 (>= 2.38), libssl3t64 (>= 3.0.0), libudev1 (>= 183)',
                 'Description': 'DHCPv4 and DHCPv6 dual-stack client (binaries and exit hooks)\n'
                                ' dhcpcd provides seamless IPv4 and IPv6 auto-configuration:\n'
                                '  * DHCPv4 client\n'
                                '  * DHCPv6 client with Prefix Delegation (PD) support\n'
                                '  * IPv4LL support (ZeroConf)\n'
                                '  * IPv6RS support (SLAAC)\n'
                                '  * ARP address conflict resolution\n'
                                '  * ARP ping profiles\n'
                                '  * Wireless SSID profiles\n'
                                ' .\n'
                                ' This package provides the binaries, exit hooks and manual '
                                'pages.\n'
                                ' .\n'
                                ' It offers a dual-stack substitute for ISC DHCP Client (dhclient) '
                                'on systems\n'
                                ' where interfaces are configured by ifupdown via '
                                '</etc/network/interfaces>\n'
                                ' using the DHCP method.\n'
                                ' .\n'
                                ' The init.d script and systemd service required for systems '
                                'without ifupdown\n'
                                ' are packaged separately as dhcpcd.\n'
                                ' .\n'
                                ' Since Debian 12 (Bookworm), dhcpcd uses Predictable Network '
                                'Interface Names\n'
                                ' on Linux ports. See NEWS.Debian for more details.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/NetworkConfiguration/dhcpcd',
                 'Installed-Size': '495',
                 'Maintainer': 'Martin-Éric Racine <martin-eric.racine@iki.fi>',
                 'Multi-Arch': 'no',
                 'Priority': 'important',
                 'Protected': 'no',
                 'Provides': 'dhcp-client',
                 'Replaces': 'dhcpcd5 (<< 1:10.1.0-11+deb13u5~)',
                 'Section': 'net',
                 'Source': 'dhcpcd',
                 'Status': 'install ok installed',
                 'Suggests': 'openresolv | resolvconf | systemd-resolved',
                 'Summary': 'DHCPv4 and DHCPv6 dual-stack client (binaries and exit hooks)',
                 'Version': '1:10.1.0-11+deb13u5'},
 'diffutils': {'Architecture': 'amd64',
               'Description': 'File comparison utilities\n'
                              ' The diffutils package provides the diff, diff3, sdiff, and cmp '
                              'programs.\n'
                              ' .\n'
                              " `diff' shows differences between two files, or each corresponding "
                              'file\n'
                              " in two directories.  `cmp' shows the offsets and line numbers "
                              'where\n'
                              " two files differ.  `cmp' can also show all the characters that\n"
                              " differ between the two files, side by side.  `diff3' shows "
                              'differences\n'
                              " among three files.  `sdiff' merges two files interactively.\n"
                              ' .\n'
                              " The set of differences produced by `diff' can be used to "
                              'distribute\n'
                              ' updates to text files (such as program source code) to other '
                              'people.\n'
                              ' This method is especially useful when the differences are small '
                              'compared\n'
                              " to the complete files.  Given `diff' output, the `patch' program "
                              'can\n'
                              ' update, or "patch", a copy of the file.',
               'Essential': 'yes',
               'Homepage': 'https://www.gnu.org/software/diffutils/',
               'Installed-Size': '1768',
               'Maintainer': 'Santiago Vila <sanvila@debian.org>',
               'Multi-Arch': 'no',
               'Pre-Depends': 'libc6 (>= 2.38)',
               'Priority': 'required',
               'Protected': 'no',
               'Replaces': 'diff',
               'Section': 'utils',
               'Status': 'install ok installed',
               'Suggests': 'diffutils-doc, wdiff',
               'Summary': 'File comparison utilities',
               'Version': '1:3.10-4'},
 'distro-info-data': {'Architecture': 'all',
                      'Breaks': 'distro-info (<< 1.0~)',
                      'Description': "information about the distributions' releases (data files)\n"
                                     ' Information about all releases of Debian and Ubuntu. The '
                                     'distro-info script\n'
                                     ' will give you the codename for e.g. the latest stable '
                                     'release of your\n'
                                     ' distribution. To get information about a specific '
                                     'distribution there are the\n'
                                     ' debian-distro-info and the ubuntu-distro-info scripts.\n'
                                     ' .\n'
                                     ' This package contains the data files.',
                      'Essential': 'no',
                      'Installed-Size': '19',
                      'Maintainer': 'Benjamin Drung <bdrung@debian.org>',
                      'Multi-Arch': 'foreign',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Section': 'devel',
                      'Status': 'install ok installed',
                      'Summary': "information about the distributions' releases (data files)",
                      'Version': '0.66+deb13u2'},
 'dmidecode': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.34)',
               'Description': 'SMBIOS/DMI table decoder\n'
                              " Dmidecode reports information about the system's hardware as "
                              'described in the\n'
                              ' system BIOS according to the SMBIOS/DMI standard.\n'
                              ' .\n'
                              ' This information typically includes system manufacturer, model '
                              'name, serial\n'
                              ' number, BIOS version, asset tag as well as a lot of other details '
                              'of varying\n'
                              ' level of interest and reliability depending on the manufacturer. '
                              'This will\n'
                              ' often include usage status for the CPU sockets, expansion slots '
                              '(e.g. AGP, PCI,\n'
                              ' ISA) and memory module slots, and the list of I/O ports (e.g. '
                              'serial, parallel,\n'
                              ' USB).\n'
                              ' .\n'
                              ' Beware that DMI data have proven to be too unreliable to be '
                              'blindly trusted.\n'
                              ' Dmidecode does not scan the hardware, it only reports what the '
                              'BIOS told it to.',
               'Essential': 'no',
               'Homepage': 'https://nongnu.org/dmidecode/',
               'Installed-Size': '229',
               'Maintainer': 'Jörg Frings-Fürst <debian@jff.email>',
               'Multi-Arch': 'foreign',
               'Priority': 'important',
               'Protected': 'no',
               'Section': 'utils',
               'Status': 'install ok installed',
               'Summary': 'SMBIOS/DMI table decoder',
               'Version': '3.6-2'},
 'dmsetup': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38), libdevmapper1.02.1 (>= 2:1.02.197)',
             'Description': 'Linux Kernel Device Mapper userspace library\n'
                            ' The Linux Kernel Device Mapper is the LVM (Linux Logical Volume '
                            'Management)\n'
                            " Team's implementation of a minimalistic kernel-space driver that "
                            'handles\n'
                            ' volume management, while keeping knowledge of the underlying device '
                            'layout\n'
                            ' in user-space.  This makes it useful for not only LVM, but software '
                            'raid,\n'
                            ' and other drivers that create "virtual" block devices.\n'
                            ' .\n'
                            ' This package contains a utility for modifying device mappings.',
             'Essential': 'no',
             'Homepage': 'https://sourceware.org/lvm2/',
             'Installed-Size': '243',
             'Maintainer': 'Debian LVM Team <team+lvm@tracker.debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'admin',
             'Source': 'lvm2 (2.03.31-2)',
             'Status': 'install ok installed',
             'Summary': 'Linux Kernel Device Mapper userspace library',
             'Version': '2:1.02.205-2'},
 'dosfstools': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38)',
                'Description': 'utilities for making and checking MS-DOS FAT filesystems\n'
                               ' The dosfstools package includes the mkfs.fat and fsck.fat '
                               'utilities, which\n'
                               ' respectively make and check MS-DOS FAT filesystems.',
                'Essential': 'no',
                'Homepage': 'https://github.com/dosfstools/dosfstools',
                'Installed-Size': '310',
                'Maintainer': 'Andreas Bombe <aeb@debian.org>',
                'Multi-Arch': 'no',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'otherosfs',
                'Status': 'install ok installed',
                'Summary': 'utilities for making and checking MS-DOS FAT filesystems',
                'Version': '4.2-1.2'},
 'dpkg': {'Architecture': 'amd64',
          'Breaks': 'libapt-pkg5.0 (<< 1.7~b), lsb-base (<< 10.2019031300)',
          'Conffiles': ' /etc/alternatives/README 7be88b21f7e386c8d5a8790c2461c92b\n'
                       ' /etc/cron.daily/dpkg 94bb6c1363245e46256908a5d52ba4fb\n'
                       ' /etc/dpkg/dpkg.cfg f4413ffb515f8f753624ae3bb365b81b\n'
                       ' /etc/logrotate.d/alternatives 5fe0af6ce1505fefdc158d9e5dbf6286\n'
                       ' /etc/logrotate.d/dpkg 9e25c8505966b5829785f34a548ae11f',
          'Depends': 'tar (>= 1.28-1)',
          'Description': 'Debian package management system\n'
                         ' This package provides the low-level infrastructure for handling the\n'
                         ' installation and removal of Debian software packages.\n'
                         ' .\n'
                         ' For Debian package development tools, install dpkg-dev.',
          'Essential': 'yes',
          'Homepage': 'https://wiki.debian.org/Teams/Dpkg',
          'Installed-Size': '6587',
          'Maintainer': 'Dpkg Developers <debian-dpkg@lists.debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'libbz2-1.0, libc6 (>= 2.38), liblzma5 (>= 5.4.0), libmd0 (>= 0.0.0), '
                         'libselinux1 (>= 3.1~), libzstd1 (>= 1.5.5), zlib1g (>= 1:1.1.4)',
          'Priority': 'required',
          'Protected': 'no',
          'Section': 'admin',
          'Status': 'install ok installed',
          'Suggests': 'apt, debsig-verify',
          'Summary': 'Debian package management system',
          'Version': '1.22.22'},
 'dracut-install': {'Architecture': 'amd64',
                    'Breaks': 'dracut-core (<< 060+5-7~)',
                    'Depends': 'libc6 (>= 2.38), libkmod2 (>= 33~)',
                    'Description': 'dracut is an event driven initramfs infrastructure '
                                   '(dracut-install)\n'
                                   ' This package just contains the dracut-install command to be '
                                   'used by\n'
                                   ' initramfs generating tools.',
                    'Essential': 'no',
                    'Homepage': 'https://github.com/dracut-ng/dracut-ng/wiki',
                    'Installed-Size': '100',
                    'Maintainer': 'Thomas Lange <lange@debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Replaces': 'dracut-core (<< 060+5-7~)',
                    'Section': 'utils',
                    'Source': 'dracut',
                    'Status': 'install ok installed',
                    'Summary': 'dracut is an event driven initramfs infrastructure '
                               '(dracut-install)',
                    'Version': '106-6'},
 'e2fsprogs': {'Architecture': 'amd64',
               'Conffiles': ' /etc/cron.d/e2scrub_all 244b6578e16a06d6fd61269241931284\n'
                            ' /etc/e2scrub.conf df38534cc670c70a91cf9b035845d244\n'
                            ' /etc/mke2fs.conf 6ce04fdb2ca015186862d66bcab35311',
               'Depends': 'logsave',
               'Description': 'ext2/ext3/ext4 file system utilities\n'
                              ' The ext2, ext3 and ext4 file systems are successors of the '
                              'original ext\n'
                              ' ("extended") file system. They are the main file system types used '
                              'for\n'
                              ' hard disks on Debian and other Linux systems.\n'
                              ' .\n'
                              ' This package contains programs for creating, checking, and '
                              'maintaining\n'
                              ' ext2/3/4-based file systems.  It also includes the "badblocks" '
                              'program,\n'
                              ' which can be used to scan for bad blocks on a disk or other '
                              'storage device.',
               'Essential': 'no',
               'Homepage': 'http://e2fsprogs.sourceforge.net',
               'Installed-Size': '1537',
               'Maintainer': "Theodore Y. Ts'o <tytso@mit.edu>",
               'Multi-Arch': 'foreign',
               'Pre-Depends': 'libblkid1 (>= 2.36), libc6 (>= 2.38), libcom-err2 (>= 1.43.9), '
                              'libext2fs2t64 (= 1.47.2-3+b12), libss2 (>= 1.38), libuuid1 (>= '
                              '2.16)',
               'Priority': 'important',
               'Protected': 'no',
               'Recommends': 'e2fsprogs-l10n',
               'Section': 'admin',
               'Source': 'e2fsprogs (1.47.2-3)',
               'Status': 'install ok installed',
               'Suggests': 'gpart, parted, fuse2fs, e2fsck-static, libarchive13t64',
               'Summary': 'ext2/ext3/ext4 file system utilities',
               'Version': '1.47.2-3+b12'},
 'eject': {'Architecture': 'amd64',
           'Depends': 'libc6 (>= 2.38), libmount1 (= 2.41.5-0+deb13u1)',
           'Description': 'ejects CDs and operates CD-Changers under Linux\n'
                          ' This program will eject CD-ROMs (assuming your drive supports the '
                          'CDROMEJECT\n'
                          ' ioctl). It also allows setting the autoeject feature.\n'
                          ' .\n'
                          ' On supported ATAPI/IDE multi-disc CD-ROM changers, it allows changing\n'
                          ' the active disc.\n'
                          ' .\n'
                          ' You can also use eject to properly disconnect external mass-storage\n'
                          ' devices like digital cameras or portable music players.',
           'Essential': 'no',
           'Homepage': 'https://github.com/util-linux/util-linux',
           'Installed-Size': '158',
           'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
           'Multi-Arch': 'foreign',
           'Priority': 'optional',
           'Protected': 'no',
           'Section': 'utils',
           'Source': 'util-linux',
           'Status': 'install ok installed',
           'Summary': 'ejects CDs and operates CD-Changers under Linux',
           'Version': '2.41.5-0+deb13u1'},
 'ethtool': {'Architecture': 'amd64',
             'Conffiles': ' /etc/network/if-pre-up.d/ethtool 09b4a447e5048a4ea0bc34732bd0278c\n'
                          ' /etc/network/if-up.d/ethtool a522a7b2b1d3e2d9a06e9690674a5d38',
             'Depends': 'libc6 (>= 2.34), libmnl0 (>= 1.0.3-4~)',
             'Description': 'display or change Ethernet device settings\n'
                            ' ethtool can be used to query and change settings such as speed, '
                            'auto-\n'
                            ' negotiation and checksum offload on many network devices, '
                            'especially\n'
                            ' Ethernet devices.',
             'Essential': 'no',
             'Homepage': 'https://www.kernel.org/pub/software/network/ethtool/',
             'Installed-Size': '775',
             'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
             'Multi-Arch': 'no',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'net',
             'Status': 'install ok installed',
             'Summary': 'display or change Ethernet device settings',
             'Version': '1:6.14.2-1'},
 'fastfetch': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.38), libyyjson0 (>= 0.10.0+ds)',
               'Description': 'neofetch-like tool for fetching system information\n'
                              ' Fastfetch is a neofetch-like tool for fetching system information '
                              'and\n'
                              ' displaying them in a pretty way. It is written mainly in C, with\n'
                              ' performance and customizability in mind.',
               'Essential': 'no',
               'Homepage': 'https://github.com/fastfetch-cli/fastfetch',
               'Installed-Size': '1805',
               'Maintainer': 'Hiago De Franco <hiagofranco@gmail.com>',
               'Multi-Arch': 'foreign',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'utils',
               'Status': 'install ok installed',
               'Summary': 'neofetch-like tool for fetching system information',
               'Version': '2.40.4+dfsg-1'},
 'fdisk': {'Architecture': 'amd64',
           'Depends': 'libc6 (>= 2.38), libfdisk1 (= 2.41.5-0+deb13u1), libmount1 (= '
                      '2.41.5-0+deb13u1), libncursesw6 (>= 6), libreadline8t64 (>= 6.0), '
                      'libsmartcols1 (= 2.41.5-0+deb13u1), libtinfo6 (>= 6)',
           'Description': 'collection of partitioning utilities\n'
                          ' This package contains the classic fdisk, sfdisk and cfdisk '
                          'partitioning\n'
                          ' utilities from the util-linux suite.\n'
                          ' .\n'
                          ' The utilities included in this package allow you to partition\n'
                          ' your hard disk. The utilities supports both modern and legacy\n'
                          ' partition tables (eg. GPT, MBR, etc).\n'
                          ' .\n'
                          ' The fdisk utility is the classical text-mode utility.\n'
                          ' The cfdisk utility gives a more userfriendly curses based interface.\n'
                          ' The sfdisk utility is mostly for automation and scripting uses.',
           'Essential': 'no',
           'Homepage': 'https://github.com/util-linux/util-linux',
           'Installed-Size': '529',
           'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
           'Multi-Arch': 'foreign',
           'Priority': 'important',
           'Protected': 'no',
           'Recommends': 'sensible-utils',
           'Section': 'utils',
           'Source': 'util-linux',
           'Status': 'install ok installed',
           'Summary': 'collection of partitioning utilities',
           'Version': '2.41.5-0+deb13u1'},
 'file': {'Architecture': 'amd64',
          'Breaks': 'debhelper (<< 12.2~)',
          'Depends': 'libc6 (>= 2.38), libmagic1t64 (= 1:5.46-5)',
          'Description': 'Recognize the type of data in a file using "magic" numbers\n'
                         ' The file command is "a file type guesser", a command-line tool that\n'
                         ' tells you in words what kind of data a file contains.\n'
                         ' .\n'
                         ' This package contains the file program itself.',
          'Essential': 'no',
          'Homepage': 'https://www.darwinsys.com/file/',
          'Installed-Size': '79',
          'Maintainer': 'Christoph Biedl <debian.axhn@manchmal.in-ulm.de>',
          'Multi-Arch': 'foreign',
          'Priority': 'standard',
          'Protected': 'no',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Summary': 'Recognize the type of data in a file using "magic" numbers',
          'Version': '1:5.46-5'},
 'findutils': {'Architecture': 'amd64',
               'Breaks': 'binstats (<< 1.08-8.1), guilt (<< 0.36-0.2), libpython3.4-minimal (<< '
                         '3.4.4-2), libpython3.5-minimal (<< 3.5.1-3), lsat (<< 0.9.7.1-2.1), mc '
                         '(<< 3:4.8.11-1), switchconf (<< 0.0.9-2.1)',
               'Description': 'utilities for finding files--find, xargs\n'
                              ' GNU findutils provides utilities to find files meeting specified\n'
                              ' criteria and perform various actions on the files which are '
                              'found.\n'
                              " This package contains 'find' and 'xargs'; however, 'locate' has\n"
                              ' been split off into a separate package.',
               'Essential': 'yes',
               'Homepage': 'https://savannah.gnu.org/projects/findutils/',
               'Installed-Size': '2160',
               'Maintainer': 'Andreas Metzler <ametzler@debian.org>',
               'Multi-Arch': 'foreign',
               'Pre-Depends': 'libc6 (>= 2.38), libselinux1 (>= 3.1~)',
               'Priority': 'required',
               'Protected': 'no',
               'Section': 'utils',
               'Status': 'install ok installed',
               'Summary': 'utilities for finding files--find, xargs',
               'Version': '4.10.0-3'},
 'galera-4': {'Architecture': 'amd64',
              'Breaks': 'galera-3 (<< 26.4)',
              'Conflicts': 'garbd-2, garbd-3, garbd2, garbd3, percona-galera-3, percona-galera-4, '
                           'percona-xtradb-cluster-galera, percona-xtradb-cluster-galera-2.x, '
                           'percona-xtradb-cluster-galera-3.x, percona-xtradb-cluster-galera-4.x, '
                           'percona-xtradb-cluster-garbd-2.x, percona-xtradb-cluster-garbd-3.x',
              'Depends': 'libc6 (>= 2.38), libgcc-s1 (>= 3.0), libssl3t64 (>= 3.0.0), libstdc++6 '
                         '(>= 14)',
              'Description': 'Replication framework for transactional applications\n'
                             ' Galera is a fast synchronous multimaster wsrep provider '
                             '(replication engine)\n'
                             ' for transactional databases and similar applications. For more '
                             'information\n'
                             ' about wsrep API see https://github.com/codership/wsrep-API. For a '
                             'description\n'
                             ' of Galera replication engine see http://galeracluster.com.\n'
                             ' .\n'
                             ' This package contains the Galera library/plugin.',
              'Essential': 'no',
              'Homepage': 'https://www.galeracluster.com/',
              'Installed-Size': '2642',
              'Maintainer': 'Debian MySQL Maintainers <pkg-mysql-maint@lists.alioth.debian.org>',
              'Multi-Arch': 'no',
              'Pre-Depends': 'adduser',
              'Priority': 'optional',
              'Protected': 'no',
              'Provides': 'galera4, percona-xtradb-cluster-galera-26, wsrep',
              'Replaces': 'galera-3 (<< 26.4)',
              'Section': 'libs',
              'Status': 'install ok installed',
              'Summary': 'Replication framework for transactional applications',
              'Version': '26.4.23-0+deb13u1'},
 'gawk': {'Architecture': 'amd64',
          'Conffiles': ' /etc/profile.d/gawk.csh b3d9e29a36f945b2065b2f88d18dadaa\n'
                       ' /etc/profile.d/gawk.sh bfc054c0862d0fad98ca641b951c7061',
          'Description': 'GNU awk, a pattern scanning and processing language\n'
                         " `awk', a program that you can use to select particular records in a\n"
                         ' file and perform operations upon them.\n'
                         ' .\n'
                         " Gawk is the GNU Project's implementation of the AWK programming "
                         'language.\n'
                         ' It conforms to the definition of the language in the POSIX 1003.2 '
                         'Command\n'
                         ' Language And Utilities Standard. This version in turn is based on the\n'
                         ' description in The AWK Programming Language, by Aho, Kernighan, and\n'
                         ' Weinberger, with the additional features defined in the System V '
                         'Release\n'
                         ' 4 version of UNIX awk. Gawk also provides more recent Bell Labs awk\n'
                         ' extensions, and some GNU-specific extensions.',
          'Essential': 'no',
          'Homepage': 'http://www.gnu.org/software/gawk/',
          'Installed-Size': '2911',
          'Maintainer': 'Adrian Bunk <bunk@debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'libc6 (>= 2.34), libgmp10 (>= 2:6.3.0+dfsg), libmpfr6 (>= 3.1.3), '
                         'libreadline8t64 (>= 6.0), libsigsegv2 (>= 2.9)',
          'Priority': 'optional',
          'Protected': 'no',
          'Provides': 'awk',
          'Section': 'interpreters',
          'Source': 'gawk (1:5.2.1-2)',
          'Status': 'install ok installed',
          'Suggests': 'gawk-doc',
          'Summary': 'GNU awk, a pattern scanning and processing language',
          'Version': '1:5.2.1-2+b1'},
 'gcc-14-base': {'Architecture': 'amd64',
                 'Breaks': 'gnat (<< 7)',
                 'Description': 'GCC, the GNU Compiler Collection (base package)\n'
                                ' This package contains files common to all languages and '
                                'libraries\n'
                                ' contained in the GNU Compiler Collection (GCC).',
                 'Essential': 'no',
                 'Homepage': 'http://gcc.gnu.org/',
                 'Installed-Size': '112',
                 'Maintainer': 'Debian GCC Maintainers <debian-gcc@lists.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'gcc-14',
                 'Status': 'install ok installed',
                 'Summary': 'GCC, the GNU Compiler Collection (base package)',
                 'Version': '14.2.0-19'},
 'gdisk': {'Architecture': 'amd64',
           'Depends': 'libc6 (>= 2.38), libgcc-s1 (>= 3.0), libncursesw6 (>= 6), libpopt0 (>= '
                      '1.14), libstdc++6 (>= 13.1), libtinfo6 (>= 6), libuuid1 (>= 2.16)',
           'Description': 'GPT fdisk text-mode partitioning tool\n'
                          ' GPT fdisk (aka gdisk) is a text-mode partitioning\n'
                          ' tool that provides utilities for Globally Unique\n'
                          ' Identifier (GUID) Partition Table (GPT) disks.\n'
                          ' .\n'
                          ' Features:\n'
                          ' .\n'
                          '  - Edit GUID partition table definitions\n'
                          '  - In place conversion of BSD disklabels to GPT\n'
                          '  - In place conversion of MBR to GPT\n'
                          '  - In place conversion of GPT to MBR\n'
                          '  - Create hybrid MBR/GPT layouts\n'
                          '  - Repair damaged GPT data structures\n'
                          '  - Repair damaged MBR structures\n'
                          '  - Back up GPT data to a file (and restore from file)',
           'Essential': 'no',
           'Homepage': 'http://sourceforge.net/projects/gptfdisk/',
           'Installed-Size': '940',
           'Maintainer': 'Jonathan Carter <jcc@debian.org>',
           'Multi-Arch': 'no',
           'Priority': 'optional',
           'Protected': 'no',
           'Recommends': 'groff-base',
           'Section': 'admin',
           'Status': 'install ok installed',
           'Summary': 'GPT fdisk text-mode partitioning tool',
           'Version': '1.0.10-2'},
 'genisoimage': {'Architecture': 'amd64',
                 'Conflicts': 'mkhybrid, mkisofs',
                 'Depends': 'libbz2-1.0, libc6 (>= 2.38), libmagic1t64 (>= 5.12), zlib1g (>= '
                            '1:1.1.4)',
                 'Description': 'Creates ISO-9660 CD-ROM filesystem images\n'
                                ' genisoimage is a pre-mastering program for creating ISO-9660 '
                                'CD-ROM\n'
                                ' filesystem images, which can then be written to CD or DVD media '
                                'using\n'
                                ' the wodim program. genisoimage includes support for making '
                                'bootable\n'
                                ' "El Torito" CDs, as well as CDs with support for the\n'
                                ' Macintosh HFS filesystem.\n'
                                ' .\n'
                                ' The package also includes extra tools useful for working with '
                                'ISO images:\n'
                                '  * mkzftree - create ISO-9660 image with compressed contents\n'
                                '  * dirsplit - easily separate large directory contents into '
                                'disks of\n'
                                '    predefined size\n'
                                '  * geteltorito - extract an El Torito boot image from a CD '
                                'image\n'
                                ' .\n'
                                ' Please install cdrkit-doc if you want most of the documentation '
                                'and\n'
                                ' README files.',
                 'Essential': 'no',
                 'Installed-Size': '1647',
                 'Maintainer': 'Joerg Jaspert <joerg@debian.org>',
                 'Multi-Arch': 'no',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'mkisofs',
                 'Replaces': 'mkisofs',
                 'Section': 'otherosfs',
                 'Source': 'cdrkit',
                 'Status': 'install ok installed',
                 'Suggests': 'wodim, cdrkit-doc',
                 'Summary': 'Creates ISO-9660 CD-ROM filesystem images',
                 'Version': '9:1.1.11-4'},
 'gettext-base': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.38)',
                  'Description': 'GNU Internationalization utilities for the base system\n'
                                 ' This package includes the gettext and ngettext programs which '
                                 'allow\n'
                                 ' other packages to internationalize the messages given by shell '
                                 'scripts.',
                  'Essential': 'no',
                  'Homepage': 'https://www.gnu.org/software/gettext/',
                  'Installed-Size': '740',
                  'Maintainer': 'Santiago Vila <sanvila@debian.org>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'standard',
                  'Protected': 'no',
                  'Section': 'utils',
                  'Source': 'gettext',
                  'Status': 'install ok installed',
                  'Summary': 'GNU Internationalization utilities for the base system',
                  'Version': '0.23.1-2'},
 'gpgv': {'Architecture': 'amd64',
          'Breaks': 'python-debian (<< 0.1.29)',
          'Depends': 'libbz2-1.0, libc6 (>= 2.38), libgcrypt20 (>= 1.11.0), libgpg-error0 (>= '
                     '1.49), zlib1g (>= 1:1.1.4)',
          'Description': 'GNU privacy guard - signature verification tool\n'
                         " GnuPG is GNU's tool for secure communication and data storage.\n"
                         ' .\n'
                         ' gpgv is actually a stripped-down version of gpg which is only able\n'
                         ' to check signatures. It is somewhat smaller than the fully-blown gpg\n'
                         ' and uses a different (and simpler) way to check that the public keys\n'
                         ' used to make the signature are valid. There are no configuration\n'
                         ' files and only a few options are implemented.',
          'Essential': 'no',
          'Homepage': 'https://www.gnupg.org/',
          'Installed-Size': '560',
          'Maintainer': 'Debian GnuPG Maintainers <pkg-gnupg-maint@lists.alioth.debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'important',
          'Protected': 'no',
          'Section': 'utils',
          'Source': 'gnupg2 (2.4.7-21+deb13u1)',
          'Status': 'install ok installed',
          'Suggests': 'gnupg',
          'Summary': 'GNU privacy guard - signature verification tool',
          'Version': '2.4.7-21+deb13u1+b5'},
 'grep': {'Architecture': 'amd64',
          'Conflicts': 'rgrep',
          'Description': 'GNU grep, egrep and fgrep\n'
                         " 'grep' is a utility to search for text in files; it can be used from "
                         'the\n'
                         " command line or in scripts.  Even if you don't want to use it, other "
                         'packages\n'
                         ' on your system probably will.\n'
                         ' .\n'
                         ' The GNU family of grep utilities may be the "fastest grep in the '
                         'west".\n'
                         ' GNU grep is based on a fast lazy-state deterministic matcher (about\n'
                         ' twice as fast as stock Unix egrep) hybridized with a '
                         'Boyer-Moore-Gosper\n'
                         ' search for a fixed string that eliminates impossible text from being\n'
                         ' considered by the full regexp matcher without necessarily having to\n'
                         ' look at every character. The result is typically many times faster\n'
                         ' than Unix grep or egrep. (Regular expressions containing '
                         'backreferencing\n'
                         ' will run more slowly, however.)',
          'Essential': 'yes',
          'Homepage': 'https://www.gnu.org/software/grep/',
          'Installed-Size': '1266',
          'Maintainer': 'Anibal Monsalve Salazar <anibal@debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'libc6 (>= 2.34), libpcre2-8-0 (>= 10.32)',
          'Priority': 'required',
          'Protected': 'no',
          'Provides': 'rgrep',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Summary': 'GNU grep, egrep and fgrep',
          'Version': '3.11-4'},
 'groff-base': {'Architecture': 'amd64',
                'Conffiles': ' /etc/groff/man.local 0430e21404e7bde42b0e0fee0fd60c00\n'
                             ' /etc/groff/mdoc.local 93e49c8bd131bfa85a469d836dd7a28a',
                'Depends': 'libc6 (>= 2.38), libgcc-s1 (>= 4.0), libstdc++6 (>= 4.1.1), '
                           'libuchardet0 (>= 0.0.1)',
                'Description': 'GNU troff text-formatting system (base system components)\n'
                               ' This package contains the traditional UN*X text formatting tools\n'
                               ' troff, nroff, tbl, eqn, and pic. These utilities, together with '
                               'the\n'
                               ' man-db package, are essential for displaying the on-line manual '
                               'pages.\n'
                               ' .\n'
                               ' groff-base is a stripped-down package containing the necessary '
                               'components\n'
                               ' to read manual pages in ASCII, Latin-1, and UTF-8, plus the '
                               'PostScript\n'
                               " device (groff's default). Users who want a full groff "
                               'installation, with\n'
                               ' the standard set of devices, fonts, macros, and documentation, '
                               'should\n'
                               ' install the groff package.',
                'Essential': 'no',
                'Homepage': 'https://www.gnu.org/software/groff/',
                'Installed-Size': '4184',
                'Maintainer': 'Colin Watson <cjwatson@debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'important',
                'Protected': 'no',
                'Section': 'text',
                'Source': 'groff',
                'Status': 'install ok installed',
                'Suggests': 'groff',
                'Summary': 'GNU troff text-formatting system (base system components)',
                'Version': '1.23.0-9'},
 'grub-cloud-amd64': {'Architecture': 'amd64',
                      'Conffiles': ' /etc/default/grub bb1ef86254b1b4acb543c21b2c1512db',
                      'Depends': 'grub2-common (>= 2.02+dfsg1-7), grub-efi-amd64-bin, '
                                 'grub-efi-amd64-signed, grub-pc-bin, shim-signed',
                      'Description': 'GRand Unified Bootloader (cloud setup)\n'
                                     ' This package contains the cloud image setup of GRUB and '
                                     'installs GRUB for the\n'
                                     ' PC/BIOS and the EFI-AMD64 architecture.\n'
                                     ' .\n'
                                     " You don't want to use this package outside of cloud images.",
                      'Essential': 'no',
                      'Installed-Size': '14',
                      'Maintainer': 'Debian Cloud Team <debian-cloud@lists.debian.org>',
                      'Multi-Arch': 'no',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Section': 'admin',
                      'Source': 'grub-cloud',
                      'Status': 'install ok installed',
                      'Summary': 'GRand Unified Bootloader (cloud setup)',
                      'Version': '0.1.1'},
 'grub-common': {'Architecture': 'amd64',
                 'Breaks': 'apport (<< 2.1.1), friendly-recovery (<< 0.2.13), '
                           'grub-efi-amd64-signed (<< 1+2.12~rc1), grub-efi-arm64-signed (<< '
                           '1+2.12~rc1), grub-efi-ia32-signed (<< 1+2.12~rc1), lupin-support (<< '
                           '0.55), mdadm (<< 2.6.7-2)',
                 'Conffiles': ' /etc/grub.d/00_header 033e1905144dec9fd7d73b4d223f20cd\n'
                              ' /etc/grub.d/05_debian_theme fe5f9d6282150de338d13b2867af0390\n'
                              ' /etc/grub.d/10_linux 276ce7766b5c0f524b40c0b9c5592d93\n'
                              ' /etc/grub.d/20_linux_xen 3f307089941f675beb576783669ac9e1\n'
                              ' /etc/grub.d/25_bli e071d24e35e554a6e6446068f59715f6\n'
                              ' /etc/grub.d/30_os-prober 9e7e433ed21c635b0d102a06da4ae5e2\n'
                              ' /etc/grub.d/30_uefi-firmware 2d918e14d15f40c01398a7534702870d\n'
                              ' /etc/grub.d/40_custom babe7de352fe18de5a238569cf4b8a11\n'
                              ' /etc/grub.d/41_custom 1d876baff8ca3841aa6ba057e881a2e4\n'
                              ' /etc/grub.d/README be58f42dfe74feb6eeb98c6a843c743f',
                 'Conflicts': 'init-select',
                 'Depends': 'libc6 (>= 2.38), libdevmapper1.02.1 (>= 2:1.02.197), libefiboot1t64 '
                            '(>= 38), libefivar1t64 (>= 38), libfreetype6 (>= 2.2.1), libfuse3-4 '
                            '(>= 3.17.2), liblzma5 (>= 5.1.1alpha+20120614), gettext-base',
                 'Description': 'GRand Unified Bootloader (common files)\n'
                                ' This package contains common files shared by the distinct '
                                'flavours of GRUB.\n'
                                ' It is shared between GRUB Legacy and GRUB 2, although a number '
                                'of files\n'
                                ' specific to GRUB 2 are here as long as they do not break GRUB '
                                'Legacy.\n'
                                ' .\n'
                                ' grub-mkrescue needs the suggested packages mtools (for UEFI '
                                'targets) and\n'
                                ' xorriso.',
                 'Essential': 'no',
                 'Homepage': 'https://www.gnu.org/software/grub/',
                 'Installed-Size': '17640',
                 'Maintainer': 'GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'os-prober (>= 1.33)',
                 'Replaces': 'grub-coreboot (<< 2.00-4), grub-efi (<< 1.99-1), grub-efi-amd64 (<< '
                             '2.00-4), grub-efi-ia32 (<< 2.00-4), grub-efi-ia64 (<< 2.00-4), '
                             'grub-ieee1275 (<< 2.00-4), grub-linuxbios (<< 1.96+20080831-1), '
                             'grub-pc (<< 2.00-4), grub-yeeloong (<< 2.00-4), init-select',
                 'Section': 'admin',
                 'Source': 'grub2',
                 'Status': 'install ok installed',
                 'Suggests': 'multiboot-doc, grub-emu, mtools, xorriso (>= 0.5.6.pl00), '
                             'desktop-base (>= 4.0.6), console-setup',
                 'Summary': 'GRand Unified Bootloader (common files)',
                 'Version': '2.12-9+deb13u4'},
 'grub-efi-amd64-bin': {'Architecture': 'amd64',
                        'Breaks': 'grub-efi-amd64-signed (<< 1+2.12~rc1)',
                        'Depends': 'grub-common (= 2.12-9+deb13u4), grub-efi-amd64-unsigned',
                        'Description': 'GRand Unified Bootloader, version 2 (EFI-AMD64 modules)\n'
                                       ' GRUB is a portable, powerful bootloader.  This version of '
                                       'GRUB is based on a\n'
                                       ' cleaner design than its predecessors, and provides the '
                                       'following new features:\n'
                                       ' .\n'
                                       '  - Scripting in grub.cfg using BASH-like syntax.\n'
                                       '  - Support for modern partition maps such as GPT.\n'
                                       '  - Modular generation of grub.cfg via update-grub.  '
                                       'Packages providing GRUB\n'
                                       '    add-ons can plug in their own script rules and trigger '
                                       'updates by invoking\n'
                                       '    update-grub.\n'
                                       ' .\n'
                                       ' This package contains GRUB modules that have been built '
                                       'for use with the\n'
                                       ' EFI-AMD64 architecture, as used by Intel Macs (unless a '
                                       'BIOS interface has\n'
                                       ' been activated).  It can be installed in parallel with '
                                       'other flavours, but\n'
                                       ' will not automatically install GRUB as the active boot '
                                       'loader nor\n'
                                       ' automatically update grub.cfg on upgrade unless '
                                       'grub-efi-amd64 is also\n'
                                       ' installed.',
                        'Essential': 'no',
                        'Homepage': 'https://www.gnu.org/software/grub/',
                        'Installed-Size': '3306',
                        'Maintainer': 'GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>',
                        'Multi-Arch': 'foreign',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Recommends': 'grub-efi-amd64-signed, efibootmgr',
                        'Replaces': 'grub-common (<= 1.97~beta2-1), grub-efi-amd64 (<< 1.99-1), '
                                    'grub2 (<< 2.12-9+deb13u4)',
                        'Section': 'admin',
                        'Source': 'grub2',
                        'Status': 'install ok installed',
                        'Summary': 'GRand Unified Bootloader, version 2 (EFI-AMD64 modules)',
                        'Version': '2.12-9+deb13u4'},
 'grub-efi-amd64-signed': {'Architecture': 'amd64',
                           'Depends': 'grub-common (= 2.12-9+deb13u4)',
                           'Description': 'GRand Unified Bootloader, version 2 (amd64 UEFI signed '
                                          'by Debian)\n'
                                          ' GRUB is a portable, powerful bootloader.  This version '
                                          'of GRUB is based on a\n'
                                          ' cleaner design than its predecessors, and provides the '
                                          'following new features:\n'
                                          ' .\n'
                                          '  - Scripting in grub.cfg using BASH-like syntax.\n'
                                          '  - Support for modern partition maps such as GPT.\n'
                                          '  - Modular generation of grub.cfg via update-grub.  '
                                          'Packages providing GRUB\n'
                                          '    add-ons can plug in their own script rules and '
                                          'trigger updates by invoking\n'
                                          '    update-grub.\n'
                                          ' .\n'
                                          ' This package contains the binaries signed by the '
                                          'Debian UEFI CA to be used by\n'
                                          ' shim-signed.',
                           'Essential': 'no',
                           'Installed-Size': '9500',
                           'Maintainer': 'GRUB Maintainers '
                                         '<pkg-grub-devel@alioth-lists.debian.net>',
                           'Multi-Arch': 'no',
                           'Priority': 'optional',
                           'Protected': 'yes',
                           'Recommends': 'shim-signed',
                           'Section': 'admin',
                           'Status': 'install ok installed',
                           'Summary': 'GRand Unified Bootloader, version 2 (amd64 UEFI signed by '
                                      'Debian)',
                           'Version': '1+2.12+9+deb13u4'},
 'grub-efi-amd64-unsigned': {'Architecture': 'amd64',
                             'Breaks': 'grub-efi-amd64-bin (<< 2.12-3~)',
                             'Depends': 'grub-common (= 2.12-9+deb13u4)',
                             'Description': 'GRand Unified Bootloader, version 2 (EFI-AMD64 '
                                            'images)\n'
                                            ' GRUB is a portable, powerful bootloader.  This '
                                            'version of GRUB is based on a\n'
                                            ' cleaner design than its predecessors, and provides '
                                            'the following new features:\n'
                                            ' .\n'
                                            '  - Scripting in grub.cfg using BASH-like syntax.\n'
                                            '  - Support for modern partition maps such as GPT.\n'
                                            '  - Modular generation of grub.cfg via update-grub.  '
                                            'Packages providing GRUB\n'
                                            '    add-ons can plug in their own script rules and '
                                            'trigger updates by invoking\n'
                                            '    update-grub.\n'
                                            ' .\n'
                                            ' This package contains GRUB images that have been '
                                            'built for use with the\n'
                                            ' EFI-AMD64 architecture, as used by Intel Macs '
                                            '(unless a BIOS interface has\n'
                                            ' been activated).  It can be installed in parallel '
                                            'with other flavours, but\n'
                                            ' will not automatically install GRUB as the active '
                                            'boot loader nor\n'
                                            ' automatically update grub.cfg on upgrade unless '
                                            'grub-efi-amd64 is also\n'
                                            ' installed.',
                             'Essential': 'no',
                             'Homepage': 'https://www.gnu.org/software/grub/',
                             'Installed-Size': '9495',
                             'Maintainer': 'GRUB Maintainers '
                                           '<pkg-grub-devel@alioth-lists.debian.net>',
                             'Multi-Arch': 'foreign',
                             'Priority': 'optional',
                             'Protected': 'no',
                             'Replaces': 'grub-efi-amd64-bin (<< 2.12-3~)',
                             'Section': 'admin',
                             'Source': 'grub2',
                             'Status': 'install ok installed',
                             'Summary': 'GRand Unified Bootloader, version 2 (EFI-AMD64 images)',
                             'Version': '2.12-9+deb13u4'},
 'grub-pc-bin': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libdevmapper1.02.1 (>= 2:1.02.197), grub-common (= '
                            '2.12-9+deb13u4)',
                 'Description': 'GRand Unified Bootloader, version 2 (PC/BIOS modules)\n'
                                ' GRUB is a portable, powerful bootloader.  This version of GRUB '
                                'is based on a\n'
                                ' cleaner design than its predecessors, and provides the following '
                                'new features:\n'
                                ' .\n'
                                '  - Scripting in grub.cfg using BASH-like syntax.\n'
                                '  - Support for modern partition maps such as GPT.\n'
                                '  - Modular generation of grub.cfg via update-grub.  Packages '
                                'providing GRUB\n'
                                '    add-ons can plug in their own script rules and trigger '
                                'updates by invoking\n'
                                '    update-grub.\n'
                                '  - VESA-based graphical mode with background image support and '
                                'complete 24-bit\n'
                                '    color set.\n'
                                '  - Support for extended charsets.  Users can write UTF-8 text to '
                                'their menu\n'
                                '    entries.\n'
                                ' .\n'
                                ' This package contains GRUB modules that have been built for use '
                                'with the\n'
                                ' traditional PC/BIOS architecture.  It can be installed in '
                                'parallel with\n'
                                ' other flavours, but will not automatically install GRUB as the '
                                'active boot\n'
                                ' loader nor automatically update grub.cfg on upgrade unless '
                                'grub-pc is also\n'
                                ' installed.',
                 'Essential': 'no',
                 'Homepage': 'https://www.gnu.org/software/grub/',
                 'Installed-Size': '3171',
                 'Maintainer': 'GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Replaces': 'grub-common (<= 1.97~beta2-1), grub-pc (<< 1.99-1), grub2 (<< '
                             '2.12-9+deb13u4)',
                 'Section': 'admin',
                 'Source': 'grub2',
                 'Status': 'install ok installed',
                 'Suggests': 'desktop-base (>= 4.0.6)',
                 'Summary': 'GRand Unified Bootloader, version 2 (PC/BIOS modules)',
                 'Version': '2.12-9+deb13u4'},
 'grub2-common': {'Architecture': 'amd64',
                  'Breaks': 'grub (<< 0.97-54), grub-cloud-amd64 (<< 0.0.4), grub-coreboot (<< '
                            '2.02+dfsg1-7), grub-doc (<< 0.97-32), grub-efi-amd64 (<< '
                            '2.02+dfsg1-7), grub-efi-arm (<< 2.02+dfsg1-7), grub-efi-arm64 (<< '
                            '2.02+dfsg1-7), grub-efi-ia32 (<< 2.02+dfsg1-7), grub-efi-ia64 (<< '
                            '2.02+dfsg1-7), grub-ieee1275 (<< 2.02+dfsg1-7), grub-legacy (<< '
                            '0.97-83~), grub-legacy-doc (<< 0.97-59), grub-pc (<< 2.02+dfsg1-7), '
                            'grub-uboot (<< 2.02+dfsg1-7), grub-xen (<< 2.02+dfsg1-7), '
                            'grub-yeeloong (<< 2.02+dfsg1-7), shim (<< '
                            '0.9+1474479173.6c180c6-0ubuntu1~)',
                  'Conffiles': ' /etc/kernel/postinst.d/zz-update-grub '
                               '5a98abefbfe97dbed36db7899251e433\n'
                               ' /etc/kernel/postrm.d/zz-update-grub '
                               '5a98abefbfe97dbed36db7899251e433',
                  'Depends': 'grub-common (= 2.12-9+deb13u4), dpkg (>= 1.15.4), libc6 (>= 2.38), '
                             'libdevmapper1.02.1 (>= 2:1.02.197), libefiboot1t64 (>= 38), '
                             'libefivar1t64 (>= 38), liblzma5 (>= 5.1.1alpha+20120614)',
                  'Description': 'GRand Unified Bootloader (common files for version 2)\n'
                                 ' This package contains common files shared by the distinct '
                                 'flavours of GRUB.\n'
                                 ' The files in this package are specific to GRUB 2, and would '
                                 'break GRUB\n'
                                 ' Legacy if installed on the same system.',
                  'Essential': 'no',
                  'Homepage': 'https://www.gnu.org/software/grub/',
                  'Installed-Size': '1404',
                  'Maintainer': 'GRUB Maintainers <pkg-grub-devel@alioth-lists.debian.net>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Replaces': 'grub, grub-cloud-amd64 (<< 0.0.4), grub-common (<< 1.99-1), '
                              'grub-coreboot (<< 2.02+dfsg1-7), grub-doc (<< 0.97-32), '
                              'grub-efi-amd64 (<< 2.02+dfsg1-7), grub-efi-arm (<< 2.02+dfsg1-7), '
                              'grub-efi-arm64 (<< 2.02+dfsg1-7), grub-efi-ia32 (<< 2.02+dfsg1-7), '
                              'grub-efi-ia64 (<< 2.02+dfsg1-7), grub-ieee1275 (<< 2.02+dfsg1-7), '
                              'grub-legacy, grub-legacy-doc (<< 0.97-59), grub-pc (<< '
                              '2.02+dfsg1-7), grub-uboot (<< 2.02+dfsg1-7), grub-xen (<< '
                              '2.02+dfsg1-7), grub-yeeloong (<< 2.02+dfsg1-7)',
                  'Section': 'admin',
                  'Source': 'grub2',
                  'Status': 'install ok installed',
                  'Summary': 'GRand Unified Bootloader (common files for version 2)',
                  'Version': '2.12-9+deb13u4'},
 'gzip': {'Architecture': 'amd64',
          'Conflicts': 'zutils (<< 1.13-2~)',
          'Description': 'GNU compression utilities\n'
                         ' This package provides the standard GNU file compression utilities, '
                         'which\n'
                         ' are also the default compression tools for Debian.  They typically '
                         'operate\n'
                         " on files with names ending in '.gz', but can also decompress files "
                         'ending\n'
                         " in '.Z' created with 'compress'.",
          'Essential': 'yes',
          'Homepage': 'https://www.gnu.org/software/gzip/',
          'Installed-Size': '256',
          'Maintainer': 'Milan Kupcevic <milan@debian.org>',
          'Multi-Arch': 'no',
          'Pre-Depends': 'libc6 (>= 2.38)',
          'Priority': 'required',
          'Protected': 'no',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Suggests': 'less',
          'Summary': 'GNU compression utilities',
          'Version': '1.13-1+deb13u1'},
 'hostname': {'Architecture': 'amd64',
              'Breaks': 'nis (<< 3.17-30)',
              'Description': 'utility to set/show the host name or domain name\n'
                             ' This package provides commands which can be used to display the '
                             "system's\n"
                             ' DNS name, and to display or set its hostname or NIS domain name.',
              'Essential': 'yes',
              'Installed-Size': '50',
              'Maintainer': 'Michael Meskes <meskes@debian.org>',
              'Multi-Arch': 'no',
              'Pre-Depends': 'libc6 (>= 2.34)',
              'Priority': 'required',
              'Protected': 'no',
              'Replaces': 'nis (<< 3.17-30)',
              'Section': 'admin',
              'Status': 'install ok installed',
              'Summary': 'utility to set/show the host name or domain name',
              'Version': '3.25'},
 'htop': {'Architecture': 'amd64',
          'Depends': 'libc6 (>= 2.38), libncursesw6 (>= 6), libtinfo6 (>= 6)',
          'Description': 'interactive processes viewer\n'
                         ' Htop is an ncursed-based process viewer similar to top, but it\n'
                         ' allows one to scroll the list vertically and horizontally to see\n'
                         ' all processes and their full command lines.\n'
                         ' .\n'
                         ' Tasks related to processes (killing, renicing) can be done without\n'
                         ' entering their PIDs.',
          'Essential': 'no',
          'Homepage': 'https://htop.dev/',
          'Installed-Size': '424',
          'Maintainer': 'Daniel Lange <DLange@debian.org>',
          'Multi-Arch': 'no',
          'Priority': 'optional',
          'Protected': 'no',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Suggests': 'lm-sensors, lsof, strace',
          'Summary': 'interactive processes viewer',
          'Version': '3.4.1-5'},
 'init': {'Architecture': 'amd64',
          'Description': 'metapackage ensuring an init system is installed\n'
                         ' This package is a metapackage which allows you to select from the '
                         'available\n'
                         ' init systems while ensuring that one of these is available on the '
                         'system at\n'
                         ' all times.',
          'Essential': 'no',
          'Installed-Size': '17',
          'Maintainer': 'Debian systemd Maintainers '
                        '<pkg-systemd-maintainers@lists.alioth.debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'systemd-sysv | sysvinit-core',
          'Priority': 'important',
          'Protected': 'yes',
          'Section': 'metapackages',
          'Source': 'init-system-helpers',
          'Status': 'install ok installed',
          'Summary': 'metapackage ensuring an init system is installed',
          'Version': '1.69~deb13u1'},
 'init-system-helpers': {'Architecture': 'all',
                         'Description': 'helper tools for all init systems\n'
                                        ' This package contains helper tools that are necessary '
                                        'for switching between\n'
                                        ' the various init systems that Debian contains (e. g. '
                                        'sysvinit or\n'
                                        ' systemd). An example is deb-systemd-helper, a script '
                                        'that enables systemd unit\n'
                                        ' files without depending on a running systemd.\n'
                                        ' .\n'
                                        ' It also includes the "service", "invoke-rc.d", and '
                                        '"update-rc.d" scripts which\n'
                                        ' provide an abstraction for enabling, disabling, '
                                        'starting, and stopping\n'
                                        ' services for all supported Debian init systems as '
                                        'specified by the policy.\n'
                                        ' .\n'
                                        ' While this package is maintained by '
                                        'pkg-systemd-maintainers, it is NOT\n'
                                        ' specific to systemd at all. Maintainers of other init '
                                        'systems are welcome to\n'
                                        ' include their helpers in this package.',
                         'Essential': 'yes',
                         'Installed-Size': '133',
                         'Maintainer': 'Debian systemd Maintainers '
                                       '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                         'Multi-Arch': 'foreign',
                         'Priority': 'required',
                         'Protected': 'no',
                         'Section': 'admin',
                         'Status': 'install ok installed',
                         'Summary': 'helper tools for all init systems',
                         'Version': '1.69~deb13u1'},
 'initramfs-tools': {'Architecture': 'all',
                     'Conffiles': ' /etc/initramfs-tools/update-initramfs.conf '
                                  'e2026d4603e7161efaccca519aeb1297\n'
                                  ' /etc/kernel/postinst.d/initramfs-tools '
                                  'acdcb03834b59261f917ae04ddc3fe6e\n'
                                  ' /etc/kernel/postrm.d/initramfs-tools '
                                  '90fb918898fffccddcbdaef13bf13b2a',
                     'Conflicts': 'linux-initramfs-tool',
                     'Depends': 'initramfs-tools-core (= 0.148.4), linux-base',
                     'Description': 'generic modular initramfs generator (automation)\n'
                                    ' This package builds a bootable initramfs for Linux kernel '
                                    'packages.  The\n'
                                    ' initramfs is loaded along with the kernel and is responsible '
                                    'for\n'
                                    ' mounting the root filesystem and starting the main init '
                                    'system.',
                     'Essential': 'no',
                     'Installed-Size': '52',
                     'Maintainer': 'Debian kernel team <debian-kernel@lists.debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Provides': 'linux-initramfs-tool',
                     'Section': 'utils',
                     'Status': 'install ok installed',
                     'Suggests': 'bash-completion',
                     'Summary': 'generic modular initramfs generator (automation)',
                     'Version': '0.148.4'},
 'initramfs-tools-bin': {'Architecture': 'amd64',
                         'Breaks': 'initramfs-tools-core (<< 0.148~)',
                         'Depends': 'libc6 (>= 2.34)',
                         'Description': 'generic modular initramfs generator (binary tools)\n'
                                        ' This package contains the unmkinitramfs program that can '
                                        'be used to\n'
                                        ' unpack an initramfs image.',
                         'Essential': 'no',
                         'Installed-Size': '44',
                         'Maintainer': 'Debian kernel team <debian-kernel@lists.debian.org>',
                         'Multi-Arch': 'foreign',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Replaces': 'initramfs-tools-core (<< 0.148~)',
                         'Section': 'utils',
                         'Source': 'initramfs-tools',
                         'Status': 'install ok installed',
                         'Summary': 'generic modular initramfs generator (binary tools)',
                         'Version': '0.148.4'},
 'initramfs-tools-core': {'Architecture': 'all',
                          'Breaks': 'miniramfs (<< 1.0.3~)',
                          'Conffiles': ' /etc/initramfs-tools/initramfs.conf '
                                       '7cd32817dcb81991da2e2a928a32fdb0',
                          'Depends': 'coreutils (>= 8.24), cpio (>= 2.12), dracut-install, '
                                     'initramfs-tools-bin (>= 0.148.4), klibc-utils (>= 2.0.4-8~), '
                                     'kmod, logsave | e2fsprogs (<< 1.45.3-1~), udev',
                          'Description': 'generic modular initramfs generator (core tools)\n'
                                         ' This package contains the mkinitramfs program that can '
                                         'be used to\n'
                                         ' create a bootable initramfs for a Linux kernel.  The '
                                         'initramfs should\n'
                                         ' be loaded along with the kernel and is then responsible '
                                         'for mounting\n'
                                         ' the root filesystem and starting the main init system.',
                          'Essential': 'no',
                          'Installed-Size': '166',
                          'Maintainer': 'Debian kernel team <debian-kernel@lists.debian.org>',
                          'Multi-Arch': 'foreign',
                          'Priority': 'optional',
                          'Protected': 'no',
                          'Recommends': 'zstd, busybox | busybox-static',
                          'Section': 'utils',
                          'Source': 'initramfs-tools',
                          'Status': 'install ok installed',
                          'Suggests': 'bash-completion',
                          'Summary': 'generic modular initramfs generator (core tools)',
                          'Version': '0.148.4'},
 'iproute2': {'Architecture': 'amd64',
              'Breaks': 'iproute2-doc',
              'Conflicts': 'arpd',
              'Depends': 'debconf (>= 0.5) | debconf-2.0, libbpf1 (>= 1:0.6.0), libc6 (>= 2.38), '
                         'libcap2 (>= 1:2.10), libdb5.3t64, libelf1t64 (>= 0.131), libmnl0 (>= '
                         '1.0.3-4~), libselinux1 (>= 3.1~), libtirpc3t64 (>= 1.0.2), libxtables12 '
                         '(>= 1.6.0+snapshot20161117), libcap2-bin',
              'Description': 'networking and traffic control tools\n'
                             ' The iproute2 suite is a collection of utilities for networking and\n'
                             ' traffic control.\n'
                             ' .\n'
                             ' These tools communicate with the Linux kernel via the (rt)netlink\n'
                             ' interface, providing advanced features not available through the\n'
                             " legacy net-tools commands 'ifconfig' and 'route'.",
              'Essential': 'no',
              'Homepage': 'https://wiki.linuxfoundation.org/networking/iproute2',
              'Installed-Size': '3774',
              'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'important',
              'Protected': 'no',
              'Provides': 'arpd',
              'Replaces': 'iproute2-doc',
              'Section': 'net',
              'Status': 'install ok installed',
              'Suggests': 'python3:any',
              'Summary': 'networking and traffic control tools',
              'Version': '6.15.0-1'},
 'iptables': {'Architecture': 'amd64',
              'Depends': 'libip4tc2 (= 1.8.11-2), libip6tc2 (= 1.8.11-2), libxtables12 (= '
                         '1.8.11-2), netbase (>= 6.0), libc6 (>= 2.38), libmnl0 (>= 1.0.3-4~), '
                         'libnetfilter-conntrack3 (>= 1.0.6), libnfnetlink0 (>= 1.0.2), libnftnl11 '
                         '(>= 1.1.6)',
              'Description': 'administration tools for packet filtering and NAT\n'
                             ' The iptables/xtables framework has been replaced by nftables. You '
                             'should\n'
                             ' consider migrating now.\n'
                             ' .\n'
                             ' iptables is the userspace command line program used to configure\n'
                             ' the Linux packet filtering and NAT ruleset. It is targeted towards '
                             'systems\n'
                             ' and networks administrators.\n'
                             ' .\n'
                             ' This package contains several different utilities, the most '
                             'important ones:\n'
                             ' .\n'
                             ' iptables-nft, iptables-nft-save, iptables-nft-restore (nft-based '
                             'version)\n'
                             ' .\n'
                             ' iptables-legacy, iptables-legacy-save, iptables-legacy-restore '
                             '(legacy version)\n'
                             ' .\n'
                             ' ip6tables-nft, ip6tables-nft-save, ip6tables-nft-restore (nft-based '
                             'version)\n'
                             ' .\n'
                             ' ip6tables-legacy, ip6tables-legacy-save, ip6tables-legacy-restore '
                             '(legacy\n'
                             ' version)\n'
                             ' .\n'
                             ' arptables-nft, arptables-nft-save, arptables-nft-restore (nft-based '
                             'version)\n'
                             ' .\n'
                             ' ebtables-nft, ebtables-nft-save, ebtables-nft-restore (nft-based '
                             'version)',
              'Essential': 'no',
              'Homepage': 'https://www.netfilter.org/',
              'Installed-Size': '2406',
              'Maintainer': 'Debian Netfilter Packaging Team '
                            '<team+pkg-netfilter-team@tracker.debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'optional',
              'Protected': 'no',
              'Recommends': 'nftables',
              'Section': 'net',
              'Status': 'install ok installed',
              'Suggests': 'firewalld, kmod',
              'Summary': 'administration tools for packet filtering and NAT',
              'Version': '1.8.11-2'},
 'iputils-ping': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.38), libcap2 (>= 1:2.10), libidn2-0 (>= 0.6)',
                  'Description': 'Tools to test the reachability of network hosts\n'
                                 ' The ping command sends ICMP ECHO_REQUEST packets to a host in '
                                 'order to\n'
                                 ' test if the host is reachable via the network.\n'
                                 ' .\n'
                                 ' This package includes a ping6 utility which supports IPv6 '
                                 'network\n'
                                 ' connections.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/iputils/iputils/',
                  'Installed-Size': '187',
                  'Maintainer': 'Noah Meyerhans <noahm@debian.org>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'important',
                  'Protected': 'no',
                  'Provides': 'ping',
                  'Recommends': 'linux-sysctl-defaults',
                  'Section': 'net',
                  'Source': 'iputils',
                  'Status': 'install ok installed',
                  'Summary': 'Tools to test the reachability of network hosts',
                  'Version': '3:20240905-3'},
 'klibc-utils': {'Architecture': 'amd64',
                 'Depends': 'libklibc (= 2.0.14-1)',
                 'Description': 'small utilities built with klibc for early boot\n'
                                ' This package contains a collection of programs that are linked\n'
                                ' against klibc. These duplicate some of the functionality of a\n'
                                ' regular Linux toolset, but are typically much smaller than '
                                'their\n'
                                ' full-function counterparts.  They are intended for inclusion in\n'
                                ' initramfs images and embedded systems.',
                 'Essential': 'no',
                 'Homepage': 'https://git.kernel.org/cgit/libs/klibc/klibc.git',
                 'Installed-Size': '479',
                 'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'klibc',
                 'Status': 'install ok installed',
                 'Summary': 'small utilities built with klibc for early boot',
                 'Version': '2.0.14-1'},
 'kmod': {'Architecture': 'amd64',
          'Breaks': 'bash-completion (<< 1:2.16.0-1)',
          'Depends': 'libc6 (>= 2.38), libssl3t64 (>= 3.0.0), libkmod2 (= 34.2-2)',
          'Description': 'tools for managing Linux kernel modules\n'
                         ' This package contains a set of programs for loading, inserting, and\n'
                         ' removing kernel modules for Linux.\n'
                         ' It replaces module-init-tools.',
          'Essential': 'no',
          'Installed-Size': '255',
          'Maintainer': "Marco d'Itri <md@linux.it>",
          'Multi-Arch': 'foreign',
          'Priority': 'important',
          'Protected': 'no',
          'Replaces': 'bash-completion (<< 1:2.16.0-1)',
          'Section': 'admin',
          'Status': 'install ok installed',
          'Summary': 'tools for managing Linux kernel modules',
          'Version': '34.2-2'},
 'less': {'Architecture': 'amd64',
          'Depends': 'libc6 (>= 2.34), libtinfo6 (>= 6)',
          'Description': 'pager program similar to more\n'
                         ' This package provides "less", a file pager (that is, a '
                         'memory-efficient\n'
                         ' utility for displaying text one screenful at a time). Less has many\n'
                         ' more features than the basic pager "more". As part of the GNU project,\n'
                         ' it is widely regarded as the standard pager on UNIX-derived systems.\n'
                         ' .\n'
                         ' Also provided are "lessecho", a simple utility for ensuring arguments\n'
                         ' with spaces are correctly quoted; "lesskey", a tool for modifying the\n'
                         ' standard (vi-like) keybindings; and "lesspipe", a filter for specific\n'
                         ' types of input, such as .doc or .txt.gz files.',
          'Essential': 'no',
          'Homepage': 'http://www.greenwoodsoftware.com/less/',
          'Installed-Size': '376',
          'Maintainer': 'Milan Kupcevic <milan@debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'important',
          'Protected': 'no',
          'Section': 'text',
          'Status': 'install ok installed',
          'Summary': 'pager program similar to more',
          'Version': '668-1'},
 'libacl1': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38)',
             'Description': 'access control list - shared library\n'
                            ' This package contains the shared library containing the POSIX '
                            '1003.1e\n'
                            ' draft standard 17 functions for manipulating access control lists.',
             'Essential': 'no',
             'Homepage': 'https://savannah.nongnu.org/projects/acl/',
             'Installed-Size': '74',
             'Maintainer': 'Guillem Jover <guillem@debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'acl (2.3.2-2)',
             'Status': 'install ok installed',
             'Summary': 'access control list - shared library',
             'Version': '2.3.2-2+b1'},
 'libaio1t64': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.4)',
                'Description': 'Linux kernel AIO access library - shared library\n'
                               ' This library enables userspace to use Linux kernel asynchronous '
                               'I/O\n'
                               ' system calls, important for the performance of databases and '
                               'other\n'
                               ' advanced applications.\n'
                               ' .\n'
                               ' This package contains the shared library.',
                'Essential': 'no',
                'Homepage': 'https://pagure.io/libaio',
                'Installed-Size': '39',
                'Maintainer': 'Guillem Jover <guillem@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'libaio (0.3.113-8)',
                'Status': 'install ok installed',
                'Summary': 'Linux kernel AIO access library - shared library',
                'Version': '0.3.113-8+b1'},
 'libapparmor1': {'Architecture': 'amd64',
                  'Breaks': 'libapparmor-perl (<< 3.0.3-3)',
                  'Depends': 'libc6 (>= 2.38)',
                  'Description': 'changehat AppArmor library\n'
                                 ' libapparmor1 provides a shared library one can compile '
                                 'programs\n'
                                 ' against in order to use various AppArmor functionality,\n'
                                 ' such as transitioning to a different AppArmor profile or hat.',
                  'Essential': 'no',
                  'Homepage': 'https://apparmor.net/',
                  'Installed-Size': '115',
                  'Maintainer': 'Debian AppArmor Team <pkg-apparmor-team@lists.alioth.debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Replaces': 'libapparmor-perl (<< 3.0.3-3)',
                  'Section': 'libs',
                  'Source': 'apparmor',
                  'Status': 'install ok installed',
                  'Summary': 'changehat AppArmor library',
                  'Version': '4.1.0-1'},
 'libapt-pkg7.0': {'Architecture': 'amd64',
                   'Breaks': 'appstream (<< 0.9.0-3~), apt (<< 1.6~), aptitude (<< 0.8.9), dpkg '
                             '(<< 1.20.8), libapt-inst1.5 (<< 0.9.9~)',
                   'Conflicts': 'libnettle8 (<< 3.9.1-2.2~)',
                   'Depends': 'libbz2-1.0, libc6 (>= 2.38), libgcc-s1 (>= 3.0), liblz4-1 (>= '
                              '0.0~r127), liblzma5 (>= 5.1.1alpha+20120614), libssl3t64 (>= '
                              '3.0.0), libstdc++6 (>= 14), libsystemd0 (>= 221), libudev1 (>= '
                              '183), libxxhash0 (>= 0.8), libzstd1 (>= 1.5.5), zlib1g (>= '
                              '1:1.2.2.3)',
                   'Description': 'package management runtime library\n'
                                  ' This library provides the common functionality for searching '
                                  'and\n'
                                  ' managing packages as well as information about packages.\n'
                                  ' Higher-level package managers can depend upon this library.\n'
                                  ' .\n'
                                  ' This includes:\n'
                                  '  * retrieval of information about packages from multiple '
                                  'sources\n'
                                  '  * retrieval of packages and all dependent packages\n'
                                  '    needed to satisfy a request either through an internal\n'
                                  '    solver or by interfacing with an external one\n'
                                  '  * authenticating the sources and validating the retrieved '
                                  'data\n'
                                  '  * installation and removal of packages in the system\n'
                                  '  * providing different transports to retrieve data over cdrom '
                                  'and\n'
                                  '    http(s) as well as an interface to add more transports '
                                  'like\n'
                                  '    tor+http(s) (apt-transport-tor).',
                   'Essential': 'no',
                   'Installed-Size': '3856',
                   'Maintainer': 'APT Development Team <deity@lists.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Provides': 'libapt-pkg (= 3.0.4)',
                   'Recommends': 'apt (>= 3.0.4)',
                   'Section': 'libs',
                   'Source': 'apt',
                   'Status': 'install ok installed',
                   'Summary': 'package management runtime library',
                   'Version': '3.0.4'},
 'libargon2-1': {'Architecture': 'amd64',
                 'Breaks': 'cryptsetup-initramfs (<< 2:2.6.1-2)',
                 'Depends': 'libc6 (>= 2.34)',
                 'Description': 'memory-hard hashing function - runtime library\n'
                                ' Argon2 is a password-hashing function that can be used to hash '
                                'passwords\n'
                                ' for credential storage, key derivation, or other applications.\n'
                                ' .\n'
                                ' There are two main versions of Argon2: Argon2i and Argon2d.\n'
                                ' Argon2i is the safest against side-channel attacks, while '
                                'Argon2d provides\n'
                                ' the highest resistance against GPU cracking attacks.\n'
                                ' .\n'
                                ' Argon2i and Argon2d are parametrized by:\n'
                                '  * A time cost, which defines the amount of computation realized '
                                'and\n'
                                '    therefore the execution time, given in number of iterations\n'
                                '  * A memory cost, which defines the memory usage, given in '
                                'kibibytes\n'
                                '  * A parallelism degree, which defines the number of parallel '
                                'threads\n'
                                ' .\n'
                                ' This package includes the dynamic library against which programs '
                                'are linked.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/P-H-C/phc-winner-argon2',
                 'Installed-Size': '58',
                 'Maintainer': 'Debian Security Tools <team+pkg-security@tracker.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'argon2 (0~20190702+dfsg-4)',
                 'Status': 'install ok installed',
                 'Summary': 'memory-hard hashing function - runtime library',
                 'Version': '0~20190702+dfsg-4+b2'},
 'libatomic1': {'Architecture': 'amd64',
                'Depends': 'gcc-14-base (= 14.2.0-19), libc6 (>= 2.14)',
                'Description': 'support library providing __atomic built-in functions\n'
                               ' library providing __atomic built-in functions. When an atomic '
                               'call cannot\n'
                               ' be turned into lock-free instructions, GCC will make calls into '
                               'this library.',
                'Essential': 'no',
                'Homepage': 'http://gcc.gnu.org/',
                'Installed-Size': '45',
                'Maintainer': 'Debian GCC Maintainers <debian-gcc@lists.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'gcc-14',
                'Status': 'install ok installed',
                'Summary': 'support library providing __atomic built-in functions',
                'Version': '14.2.0-19'},
 'libattr1': {'Architecture': 'amd64',
              'Conffiles': ' /etc/xattr.conf 743ca3f83ea263f1f56ad1f63f907bdb',
              'Depends': 'libc6 (>= 2.4)',
              'Description': 'extended attribute handling - shared library\n'
                             ' Contains the runtime environment required by programs that make '
                             'use\n'
                             ' of extended attributes.',
              'Essential': 'no',
              'Homepage': 'https://savannah.nongnu.org/projects/attr/',
              'Installed-Size': '60',
              'Maintainer': 'Guillem Jover <guillem@debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'attr',
              'Status': 'install ok installed',
              'Summary': 'extended attribute handling - shared library',
              'Version': '1:2.5.2-3'},
 'libaudit-common': {'Architecture': 'all',
                     'Conffiles': ' /etc/libaudit.conf cdc703f9d27f0d980271a9e95d0f18b2',
                     'Description': 'Dynamic library for security auditing - common files\n'
                                    ' The audit-libs package contains the dynamic libraries needed '
                                    'for\n'
                                    ' applications to use the audit framework. It is used to '
                                    'monitor systems for\n'
                                    ' security related events.\n'
                                    ' .\n'
                                    ' This package contains the libaudit.conf configuration file '
                                    'and the associated\n'
                                    ' manpage.',
                     'Essential': 'no',
                     'Homepage': 'https://people.redhat.com/sgrubb/audit/',
                     'Installed-Size': '25',
                     'Maintainer': 'Laurent Bigonville <bigon@debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'libs',
                     'Source': 'audit',
                     'Status': 'install ok installed',
                     'Summary': 'Dynamic library for security auditing - common files',
                     'Version': '1:4.0.2-2+deb13u1'},
 'libaudit1': {'Architecture': 'amd64',
               'Depends': 'libaudit-common (>= 1:4.0.2-2+deb13u1), libc6 (>= 2.38), libcap-ng0 (>= '
                          '0.7.9)',
               'Description': 'Dynamic library for security auditing\n'
                              ' The audit-libs package contains the dynamic libraries needed for\n'
                              ' applications to use the audit framework. It is used to monitor '
                              'systems for\n'
                              ' security related events.',
               'Essential': 'no',
               'Homepage': 'https://people.redhat.com/sgrubb/audit/',
               'Installed-Size': '198',
               'Maintainer': 'Laurent Bigonville <bigon@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'audit',
               'Status': 'install ok installed',
               'Summary': 'Dynamic library for security auditing',
               'Version': '1:4.0.2-2+deb13u1'},
 'libblkid1': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.38)',
               'Description': 'block device ID library\n'
                              ' The blkid library allows system programs such as fsck and mount '
                              'to\n'
                              ' quickly and easily find block devices by filesystem UUID or '
                              'label.\n'
                              ' This allows system administrators to avoid specifying filesystems '
                              'by\n'
                              ' hard-coded device names and use a logical naming system instead.',
               'Essential': 'no',
               'Homepage': 'https://github.com/util-linux/util-linux',
               'Installed-Size': '453',
               'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'util-linux',
               'Status': 'install ok installed',
               'Summary': 'block device ID library',
               'Version': '2.41.5-0+deb13u1'},
 'libbpf1': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38), libelf1t64 (>= 0.144), zlib1g (>= 1:1.2.3.3)',
             'Description': 'eBPF helper library (shared library)\n'
                            ' libbpf is a library for loading eBPF programs and reading and\n'
                            ' manipulating eBPF objects from user-space.\n'
                            ' .\n'
                            ' This package contains the shared library.',
             'Essential': 'no',
             'Installed-Size': '452',
             'Maintainer': 'Sudip Mukherjee <sudipm.mukherjee@gmail.com>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'libbpf (1.5.0-3)',
             'Status': 'install ok installed',
             'Summary': 'eBPF helper library (shared library)',
             'Version': '1:1.5.0-3'},
 'libbrotli1': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.29)',
                'Description': 'library implementing brotli encoder and decoder (shared '
                               'libraries)\n'
                               ' Brotli is a generic-purpose lossless compression algorithm\n'
                               ' that compresses data using a combination of a modern variant\n'
                               ' of the LZ77 algorithm, Huffman coding and 2nd order context '
                               'modeling,\n'
                               ' with a compression ratio comparable to the best currently '
                               'available\n'
                               ' general-purpose compression methods. It is similar in speed with\n'
                               ' deflate but offers more dense compression.\n'
                               ' .\n'
                               ' This package installs shared libraries.',
                'Essential': 'no',
                'Homepage': 'https://github.com/google/brotli',
                'Installed-Size': '865',
                'Maintainer': 'Tomasz Buchert <tomasz@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'brotli',
                'Status': 'install ok installed',
                'Summary': 'library implementing brotli encoder and decoder (shared libraries)',
                'Version': '1.1.0-2+deb13u1'},
 'libbsd0': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38), libmd0 (>= 1.0.3-2)',
             'Description': 'utility functions from BSD systems - shared library\n'
                            ' This library provides some C functions such as strlcpy() that are '
                            'commonly\n'
                            ' available on BSD systems but not on others like GNU systems.\n'
                            ' .\n'
                            ' For a detailed list of the provided functions, please see the '
                            'libbsd-dev\n'
                            ' package description.',
             'Essential': 'no',
             'Homepage': 'https://libbsd.freedesktop.org/',
             'Installed-Size': '214',
             'Maintainer': 'Guillem Jover <guillem@debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'libbsd',
             'Status': 'install ok installed',
             'Summary': 'utility functions from BSD systems - shared library',
             'Version': '0.12.2-2'},
 'libbz2-1.0': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.4)',
                'Description': 'high-quality block-sorting file compressor library - runtime\n'
                               ' This package contains libbzip2 which is used by the bzip2 '
                               'compressor.\n'
                               ' .\n'
                               ' bzip2 is a freely available, patent free, data compressor.\n'
                               ' .\n'
                               ' bzip2 compresses files using the Burrows-Wheeler block-sorting '
                               'text\n'
                               ' compression algorithm, and Huffman coding.  Compression is '
                               'generally\n'
                               ' considerably better than that achieved by more conventional\n'
                               ' LZ77/LZ78-based compressors, and approaches the performance of '
                               'the PPM\n'
                               ' family of statistical compressors.\n'
                               ' .\n'
                               ' The archive file format of bzip2 (.bz2) is incompatible with that '
                               'of its\n'
                               ' predecessor, bzip (.bz).',
                'Essential': 'no',
                'Homepage': 'https://sourceware.org/bzip2/',
                'Installed-Size': '96',
                'Maintainer': 'Anibal Monsalve Salazar <anibal@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'bzip2',
                'Status': 'install ok installed',
                'Summary': 'high-quality block-sorting file compressor library - runtime',
                'Version': '1.0.8-6'},
 'libc-bin': {'Architecture': 'amd64',
              'Breaks': 'dh-lua (<< 27+nmu1~)',
              'Conffiles': ' /etc/bindresvport.blacklist 4c09213317e4e3dd3c71d74404e503c5\n'
                           ' /etc/default/nss d6d5d6f621fb3ead2548076ce81e309c\n'
                           ' /etc/gai.conf 28fa76ff5a9e0566eaa1e11f1ce51f09\n'
                           ' /etc/ld.so.conf 4317c6de8564b68d628c21efa96b37e4\n'
                           ' /etc/ld.so.conf.d/libc.conf d4d833fd095fb7b90e1bb4a547f16de6',
              'Depends': 'libc6 (>> 2.41), libc6 (<< 2.42)',
              'Description': 'GNU C Library: Binaries\n'
                             ' This package contains utility programs related to the GNU C '
                             'Library.\n'
                             ' .\n'
                             '  * getconf: query system configuration variables\n'
                             '  * getent: get entries from administrative databases\n'
                             '  * iconv, iconvconfig: convert between character encodings\n'
                             '  * ldd, ldconfig: print/configure shared library dependencies\n'
                             '  * locale, localedef: show/generate locale definitions\n'
                             '  * tzselect, zdump, zic: select/dump/compile time zones',
              'Essential': 'yes',
              'Homepage': 'https://www.gnu.org/software/libc/libc.html',
              'Installed-Size': '2123',
              'Maintainer': 'GNU Libc Maintainers <debian-glibc@lists.debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'required',
              'Protected': 'no',
              'Recommends': 'manpages',
              'Section': 'libs',
              'Source': 'glibc',
              'Status': 'install ok installed',
              'Summary': 'GNU C Library: Binaries',
              'Version': '2.41-12+deb13u5'},
 'libc-l10n': {'Architecture': 'all',
               'Description': 'GNU C Library: localization files\n'
                              ' This package contains the translation files for the GNU C library '
                              'and\n'
                              ' utility programs.',
               'Essential': 'no',
               'Homepage': 'https://www.gnu.org/software/libc/libc.html',
               'Installed-Size': '4740',
               'Maintainer': 'GNU Libc Maintainers <debian-glibc@lists.debian.org>',
               'Multi-Arch': 'foreign',
               'Priority': 'standard',
               'Protected': 'no',
               'Section': 'localization',
               'Source': 'glibc',
               'Status': 'install ok installed',
               'Summary': 'GNU C Library: localization files',
               'Version': '2.41-12+deb13u5'},
 'libc6': {'Architecture': 'amd64',
           'Breaks': 'base-files (<< 13.3~), chrony (<< 4.2-3~), dhcpcd (<< 1:10.1.0-7~), '
                     'fakechroot (<< 2.19-3.5), firefox (<< 91~), firefox-esr (<< 91~), '
                     'gnumach-image-1.8-486 (<< 2:1.8+git20210923~), gnumach-image-1.8-486-dbg (<< '
                     '2:1.8+git20210923~), gnumach-image-1.8-xen-486 (<< 2:1.8+git20210923~), '
                     'gnumach-image-1.8-xen-486-dbg (<< 2:1.8+git20210923~), hurd (<< '
                     '1:0.9.git20220301-2), libamdhip64-5 (<< 5.7.1-5+b1), libhiprtc-builtins5 (<< '
                     '5.7.1-5+b1), librccl1 (<< 5.4.3-3+b1), libswupdate0.1 (<< '
                     '2024.12.1+dfsg-1+b3), locales (<< 2.41), locales-all (<< 2.41), lua-swupdate '
                     '(<< 2024.12.1+dfsg-1+b3), nscd (<< 2.41), pd-scaf (<< '
                     '1:0.14.1+darcs20180201-6+b4), postgresql-15-pllua (<< 1:2.0.12-4), '
                     'postgresql-17-pllua (<< 1:2.0.12-3+b2), python3-iptables (<< 1.0.0-2), '
                     'python3-mrgingham (<< 1.25-1), python3-onnxruntime (<< 1.20.1+dfsg-2~), '
                     'sysvinit (<< 3.09-2~), sysvinit-core (<< 3.09-2~), tinydns (<< 1:1.05-14), '
                     'uwsgi-plugin-pypy3 (<< 0.0.2+b1), valgrind (<< 1:3.19.0-1~)',
           'Conffiles': ' /etc/ld.so.conf.d/x86_64-linux-gnu.conf d4e7a7b88a71b5ffd9e2644e71a0cfab',
           'Depends': 'libgcc-s1',
           'Description': 'GNU C Library: Shared libraries\n'
                          ' Contains the standard libraries that are used by nearly all programs '
                          'on\n'
                          ' the system. This package includes shared versions of the standard C '
                          'library\n'
                          ' and the standard math library, as well as many others.',
           'Essential': 'no',
           'Homepage': 'https://www.gnu.org/software/libc/libc.html',
           'Installed-Size': '13223',
           'Maintainer': 'GNU Libc Maintainers <debian-glibc@lists.debian.org>',
           'Multi-Arch': 'same',
           'Priority': 'optional',
           'Protected': 'no',
           'Recommends': 'libidn2-0 (>= 2.0.5~)',
           'Replaces': 'libc6-amd64',
           'Section': 'libs',
           'Source': 'glibc',
           'Status': 'install ok installed',
           'Suggests': 'glibc-doc, debconf | debconf-2.0, libc-l10n, locales, libnss-nis, '
                       'libnss-nisplus',
           'Summary': 'GNU C Library: Shared libraries',
           'Version': '2.41-12+deb13u5'},
 'libcap-ng0': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38)',
                'Description': 'alternate POSIX capabilities library\n'
                               ' This library implements the user-space interfaces to the POSIX\n'
                               ' 1003.1e capabilities available in Linux kernels.  These '
                               'capabilities are\n'
                               ' a partitioning of the all powerful root privilege into a set of '
                               'distinct\n'
                               ' privileges.\n'
                               ' .\n'
                               ' The libcap-ng library is intended to make programming with POSIX\n'
                               ' capabilities much easier than the traditional libcap library.\n'
                               ' .\n'
                               ' This package contains dynamic libraries for libcap-ng.',
                'Essential': 'no',
                'Homepage': 'https://people.redhat.com/sgrubb/libcap-ng',
                'Installed-Size': '66',
                'Maintainer': 'Håvard F. Aasen <havard.f.aasen@pfft.no>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'libcap-ng (0.8.5-4)',
                'Status': 'install ok installed',
                'Summary': 'alternate POSIX capabilities library',
                'Version': '0.8.5-4+b1'},
 'libcap2': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38)',
             'Description': 'POSIX 1003.1e capabilities (library)\n'
                            ' Libcap implements the user-space interfaces to the POSIX 1003.1e '
                            'capabilities\n'
                            ' available in Linux kernels. These capabilities are a partitioning of '
                            'the all\n'
                            ' powerful root privilege into a set of distinct privileges.\n'
                            ' .\n'
                            ' This package contains the shared library.',
             'Essential': 'no',
             'Homepage': 'https://sites.google.com/site/fullycapable/',
             'Installed-Size': '92',
             'Maintainer': 'Christian Kastner <ckk@debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'libcap2 (1:2.75-10+deb13u1)',
             'Status': 'install ok installed',
             'Summary': 'POSIX 1003.1e capabilities (library)',
             'Version': '1:2.75-10+deb13u1+b3'},
 'libcap2-bin': {'Architecture': 'amd64',
                 'Breaks': 'libcap-bin',
                 'Depends': 'libc6 (>= 2.38), libcap2 (>= 1:2.63)',
                 'Description': 'POSIX 1003.1e capabilities (utilities)\n'
                                ' Libcap implements the user-space interfaces to the POSIX 1003.1e '
                                'capabilities\n'
                                ' available in Linux kernels. These capabilities are a '
                                'partitioning of the all\n'
                                ' powerful root privilege into a set of distinct privileges.\n'
                                ' .\n'
                                ' This package contains additional utilities.',
                 'Essential': 'no',
                 'Homepage': 'https://sites.google.com/site/fullycapable/',
                 'Installed-Size': '132',
                 'Maintainer': 'Christian Kastner <ckk@debian.org>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'important',
                 'Protected': 'no',
                 'Recommends': 'libpam-cap',
                 'Replaces': 'libcap-bin',
                 'Section': 'utils',
                 'Source': 'libcap2 (1:2.75-10+deb13u1)',
                 'Status': 'install ok installed',
                 'Summary': 'POSIX 1003.1e capabilities (utilities)',
                 'Version': '1:2.75-10+deb13u1+b3'},
 'libcbor0.10': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.14)',
                 'Description': 'library for parsing and generating CBOR (RFC 7049)\n'
                                ' CBOR is a general-purpose schema-less binary data format, '
                                'defined in\n'
                                ' RFC 7049. This package provides a C library for parsing and '
                                'generating\n'
                                ' CBOR. The main features are:\n'
                                ' .\n'
                                '  - Complete RFC conformance\n'
                                '  - Robust C99 implementation\n'
                                '  - Layered architecture offers both control and convenience\n'
                                '  - Flexible memory management\n'
                                '  - No shared global state - threading friendly\n'
                                '  - Proper handling of UTF-8\n'
                                '  - Full support for streams & incremental processing\n'
                                '  - Extensive documentation and test suite\n'
                                '  - No runtime dependencies, small footprint\n'
                                ' .\n'
                                ' This package contains the runtime library.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/PJK/libcbor',
                 'Installed-Size': '94',
                 'Maintainer': 'Vincent Bernat <bernat@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'libcbor',
                 'Status': 'install ok installed',
                 'Summary': 'library for parsing and generating CBOR (RFC 7049)',
                 'Version': '0.10.2-2'},
 'libcom-err2': {'Architecture': 'amd64',
                 'Breaks': 'libcom-err2t64 (<< 1.47.0-2.4~exp1~), libcomerr2 (<< 1.43.9-1~)',
                 'Depends': 'libc6 (>= 2.38)',
                 'Description': 'common error description library\n'
                                ' libcomerr is an attempt to present a common error-handling '
                                'mechanism to\n'
                                ' manipulate the most common form of error code in a fashion that '
                                'does not\n'
                                ' have the problems identified with mechanisms commonly in use.',
                 'Essential': 'no',
                 'Homepage': 'http://e2fsprogs.sourceforge.net',
                 'Installed-Size': '64',
                 'Maintainer': "Theodore Y. Ts'o <tytso@mit.edu>",
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'libcom-err2t64 (= 1.47.2-3+b12), libcomerr2 (= 1.47.2-3+b12)',
                 'Replaces': 'libcom-err2t64, libcomerr2 (<< 1.43.9-1~)',
                 'Section': 'libs',
                 'Source': 'e2fsprogs (1.47.2-3)',
                 'Status': 'install ok installed',
                 'Summary': 'common error description library',
                 'Version': '1.47.2-3+b12'},
 'libconfig-inifiles-perl': {'Architecture': 'all',
                             'Description': 'read .ini-style configuration files\n'
                                            ' Config::IniFiles provides a way to have readable '
                                            'configuration files\n'
                                            ' outside your Perl script. Configurations can be '
                                            'imported (inherited,\n'
                                            ' stacked, ...), sections can be grouped, and settings '
                                            'can be accessed\n'
                                            ' from a tied hash.',
                             'Essential': 'no',
                             'Homepage': 'https://metacpan.org/release/Config-IniFiles/',
                             'Installed-Size': '122',
                             'Maintainer': 'Debian Perl Group '
                                           '<pkg-perl-maintainers@lists.alioth.debian.org>',
                             'Multi-Arch': 'foreign',
                             'Priority': 'optional',
                             'Protected': 'no',
                             'Section': 'perl',
                             'Status': 'install ok installed',
                             'Summary': 'read .ini-style configuration files',
                             'Version': '3.000003-3+deb13u1'},
 'libcrypt1': {'Architecture': 'amd64',
               'Conflicts': 'libpam0g (<< 1.4.0-10)',
               'Depends': 'libc6 (>= 2.38)',
               'Description': 'libcrypt shared library\n'
                              ' libxcrypt is a modern library for one-way hashing of passwords.\n'
                              ' It supports DES, MD5, NTHASH, SUNMD5, SHA-2-256, SHA-2-512, and\n'
                              ' bcrypt-based password hashes\n'
                              " It provides the traditional Unix 'crypt' and 'crypt_r' "
                              'interfaces,\n'
                              " as well as a set of extended interfaces like 'crypt_gensalt'.",
               'Essential': 'no',
               'Installed-Size': '234',
               'Maintainer': "Marco d'Itri <md@linux.it>",
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Replaces': 'libc6 (<< 2.29-4)',
               'Section': 'libs',
               'Source': 'libxcrypt',
               'Status': 'install ok installed',
               'Summary': 'libcrypt shared library',
               'Version': '1:4.4.38-1'},
 'libcurl4t64': {'Architecture': 'amd64',
                 'Breaks': 'libcurl4 (<< 8.14.1-2+deb13u7)',
                 'Conflicts': 'libcurl3',
                 'Depends': 'libbrotli1 (>= 0.6.0), libc6 (>= 2.38), libgssapi-krb5-2 (>= 1.17), '
                            'libidn2-0 (>= 2.0.0), libldap2 (>= 2.6.2), libnghttp2-14 (>= 1.50.0), '
                            'libnghttp3-9 (>= 0.15.0), libpsl5t64 (>= 0.16.0), librtmp1 (>= 2.3), '
                            'libssh2-1t64 (>= 1.11.1), libssl3t64 (>= 3.3.0), libzstd1 (>= 1.5.5), '
                            'zlib1g (>= 1:1.2.3.4)',
                 'Description': 'easy-to-use client-side URL transfer library (OpenSSL flavour)\n'
                                ' libcurl is an easy-to-use client-side URL transfer library, '
                                'supporting DICT,\n'
                                ' FILE, FTP, FTPS, GOPHER, HTTP, HTTPS, IMAP, IMAPS, LDAP, LDAPS, '
                                'POP3, POP3S,\n'
                                ' RTMP, RTSP, SCP, SFTP, SMTP, SMTPS, TELNET and TFTP.\n'
                                ' .\n'
                                ' libcurl supports SSL certificates, HTTP POST, HTTP PUT, FTP '
                                'uploading, HTTP\n'
                                ' form based upload, proxies, cookies, user+password '
                                'authentication (Basic,\n'
                                ' Digest, NTLM, Negotiate, Kerberos), file transfer resume, http '
                                'proxy tunneling\n'
                                ' and more!\n'
                                ' .\n'
                                ' libcurl is free, thread-safe, IPv6 compatible, feature rich, '
                                'well supported,\n'
                                ' fast, thoroughly documented and is already used by many known, '
                                'big and\n'
                                ' successful companies and numerous applications.\n'
                                ' .\n'
                                ' SSL support is provided by OpenSSL.',
                 'Essential': 'no',
                 'Homepage': 'https://curl.se/',
                 'Installed-Size': '1013',
                 'Maintainer': 'Debian Curl Maintainers <team+curl@tracker.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'libcurl4 (= 8.14.1-2+deb13u7)',
                 'Recommends': 'ca-certificates',
                 'Replaces': 'libcurl3, libcurl4',
                 'Section': 'libs',
                 'Source': 'curl',
                 'Status': 'install ok installed',
                 'Summary': 'easy-to-use client-side URL transfer library (OpenSSL flavour)',
                 'Version': '8.14.1-2+deb13u7'},
 'libdb5.3t64': {'Architecture': 'amd64',
                 'Breaks': 'libdb5.3 (<< 5.3.28+dfsg2-9)',
                 'Depends': 'libc6 (>= 2.38)',
                 'Description': 'Berkeley v5.3 Database Libraries [runtime]\n'
                                ' This is the runtime package for programs that use the v5.3 '
                                'Berkeley\n'
                                ' database library.',
                 'Essential': 'no',
                 'Homepage': 'http://www.oracle.com/technetwork/database/database-technologies/berkeleydb/overview/index.html',
                 'Installed-Size': '1854',
                 'Maintainer': 'Debian QA Group <packages@qa.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'libdb5.3 (= 5.3.28+dfsg2-9)',
                 'Replaces': 'libdb5.3',
                 'Section': 'libs',
                 'Source': 'db5.3',
                 'Status': 'install ok installed',
                 'Summary': 'Berkeley v5.3 Database Libraries [runtime]',
                 'Version': '5.3.28+dfsg2-9'},
 'libdbi-perl': {'Architecture': 'amd64',
                 'Depends': 'perl (>= 5.40.1-6+deb13u1), perlapi-5.40.1, libc6 (>= 2.38)',
                 'Description': 'Perl Database Interface (DBI)\n'
                                ' DBI (DataBase Interface) is a Perl framework that provides a '
                                'common interface\n'
                                ' to access various backend databases in a uniform manner. DBD '
                                '(DataBase Driver)\n'
                                ' modules provide implementations for various backend data storage '
                                'mechanisms\n'
                                ' including networked relational databases (particularly SQL '
                                'databases) and even\n'
                                ' web services such as the Google search engine.\n'
                                ' .\n'
                                ' It is extremely portable and available for a wide range of '
                                'operating systems,\n'
                                ' architectures and data stores, including:\n'
                                ' .\n'
                                '  * Oracle\n'
                                '  * Microsoft SQL Server\n'
                                '  * IBM DB2\n'
                                '  * SQLite\n'
                                '  * PostgreSQL\n'
                                '  * Firebird\n'
                                '  * MySQL',
                 'Essential': 'no',
                 'Homepage': 'https://dbi.perl.org/',
                 'Installed-Size': '2548',
                 'Maintainer': 'Debian Perl Group <pkg-perl-maintainers@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'dh-sequence-perl-dbi, perl-dbdabi-94',
                 'Section': 'perl',
                 'Status': 'install ok installed',
                 'Suggests': 'libclone-perl (>= 0.47), libmldbm-perl, libnet-daemon-perl, '
                             'libsql-statement-perl',
                 'Summary': 'Perl Database Interface (DBI)',
                 'Version': '1.656-1~deb13u1'},
 'libdbus-1-3': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libsystemd0',
                 'Description': 'simple interprocess messaging system (library)\n'
                                ' D-Bus is a message bus, used for sending messages between '
                                'applications.\n'
                                ' Conceptually, it fits somewhere in between raw sockets and CORBA '
                                'in\n'
                                ' terms of complexity.\n'
                                ' .\n'
                                ' D-Bus supports broadcast messages, asynchronous messages (thus\n'
                                ' decreasing latency), authentication, and more. It is designed to '
                                'be\n'
                                ' low-overhead; messages are sent using a binary protocol, not '
                                'using\n'
                                ' XML. D-Bus also supports a method call mapping for its messages, '
                                'but\n'
                                ' it is not required; this makes using the system quite simple.\n'
                                ' .\n'
                                ' It comes with several bindings, including GLib, Python, Qt and '
                                'Java.\n'
                                ' .\n'
                                ' The message bus daemon can be found in the dbus-daemon package.',
                 'Essential': 'no',
                 'Homepage': 'https://dbus.freedesktop.org/',
                 'Installed-Size': '445',
                 'Maintainer': 'Utopia Maintenance Team '
                               '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'dbus',
                 'Section': 'libs',
                 'Source': 'dbus',
                 'Status': 'install ok installed',
                 'Summary': 'simple interprocess messaging system (library)',
                 'Version': '1.16.2-2'},
 'libdebconfclient0': {'Architecture': 'amd64',
                       'Depends': 'libc6 (>= 2.38)',
                       'Description': 'Debian Configuration Management System (C-implementation '
                                      'library)\n'
                                      ' Debconf is a configuration management system for Debian '
                                      'packages. It is\n'
                                      ' used by some packages to prompt you for information before '
                                      'they are\n'
                                      ' installed. cdebconf is a reimplementation of the original '
                                      'debconf in C.\n'
                                      ' .\n'
                                      ' This library allows C programs to interface with cdebconf.',
                       'Essential': 'no',
                       'Installed-Size': '38',
                       'Maintainer': 'Debian Install System Team <debian-boot@lists.debian.org>',
                       'Multi-Arch': 'same',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'libs',
                       'Source': 'cdebconf',
                       'Status': 'install ok installed',
                       'Summary': 'Debian Configuration Management System (C-implementation '
                                  'library)',
                       'Version': '0.280'},
 'libdevmapper1.02.1': {'Architecture': 'amd64',
                        'Depends': 'libc6 (>= 2.38), libselinux1 (>= 3.1~), libudev1 (>= 183), '
                                   'dmsetup (>= 2:1.02.205-2~)',
                        'Description': 'Linux Kernel Device Mapper userspace library\n'
                                       ' The Linux Kernel Device Mapper is the LVM (Linux Logical '
                                       'Volume Management)\n'
                                       " Team's implementation of a minimalistic kernel-space "
                                       'driver that handles\n'
                                       ' volume management, while keeping knowledge of the '
                                       'underlying device layout\n'
                                       ' in user-space.  This makes it useful for not only LVM, '
                                       'but software raid,\n'
                                       ' and other drivers that create "virtual" block devices.\n'
                                       ' .\n'
                                       ' This package contains the (user-space) shared library for '
                                       'accessing the\n'
                                       ' device-mapper; it allows usage of the device-mapper '
                                       'through a clean,\n'
                                       ' consistent interface (as opposed to through kernel '
                                       'ioctls).',
                        'Essential': 'no',
                        'Homepage': 'https://sourceware.org/lvm2/',
                        'Installed-Size': '481',
                        'Maintainer': 'Debian LVM Team <team+lvm@tracker.debian.org>',
                        'Multi-Arch': 'same',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Section': 'libs',
                        'Source': 'lvm2 (2.03.31-2)',
                        'Status': 'install ok installed',
                        'Summary': 'Linux Kernel Device Mapper userspace library',
                        'Version': '2:1.02.205-2'},
 'libduktape207': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.38)',
                   'Description': 'embeddable Javascript engine, library\n'
                                  ' Duktape is an embeddable Javascript engine, with a focus on '
                                  'portability\n'
                                  ' and compact footprint.\n'
                                  ' .\n'
                                  ' Duktape is easy to integrate into a C/C++ project: add '
                                  'duktape.c, duktape.h,\n'
                                  ' and duk_config.h to your build, and use the Duktape API to '
                                  'call Ecmascript\n'
                                  ' functions from C code and vice versa.\n'
                                  ' .\n'
                                  ' This package contains the shared library.',
                   'Essential': 'no',
                   'Homepage': 'https://duktape.org',
                   'Installed-Size': '319',
                   'Maintainer': 'Debian IoT Maintainers '
                                 '<debian-iot-maintainers@lists.alioth.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'duktape (2.7.0-2)',
                   'Status': 'install ok installed',
                   'Summary': 'embeddable Javascript engine, library',
                   'Version': '2.7.0-2+b2'},
 'libedit2': {'Architecture': 'amd64',
              'Depends': 'libbsd0 (>= 0.1.3), libc6 (>= 2.38), libtinfo6 (>= 6)',
              'Description': 'BSD editline and history libraries\n'
                             ' Command line editor library provides generic line editing,\n'
                             ' history, and tokenization functions.\n'
                             ' .\n'
                             ' It slightly resembles GNU readline.',
              'Essential': 'no',
              'Homepage': 'https://www.thrysoee.dk/editline/',
              'Installed-Size': '262',
              'Maintainer': 'LLVM Packaging Team <pkg-llvm-team@lists.alioth.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Replaces': 'libedit-dev (<< 3.1-20180525-2~)',
              'Section': 'libs',
              'Source': 'libedit',
              'Status': 'install ok installed',
              'Summary': 'BSD editline and history libraries',
              'Version': '3.1-20250104-1'},
 'libefiboot1t64': {'Architecture': 'amd64',
                    'Breaks': 'libefiboot1 (<< 38-3.1+deb13u1)',
                    'Depends': 'libc6 (>= 2.38), libefivar1t64 (>= 38)',
                    'Description': 'Library to manage UEFI variables\n'
                                   ' Library to allow for the manipulation of UEFI variables '
                                   'related to booting.',
                    'Essential': 'no',
                    'Homepage': 'https://github.com/rhinstaller/efivar',
                    'Installed-Size': '137',
                    'Maintainer': 'Debian UEFI Maintainers <debian-efi@lists.debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'libefiboot1 (= 38-3.1+deb13u1)',
                    'Replaces': 'libefiboot1',
                    'Section': 'libs',
                    'Source': 'efivar',
                    'Status': 'install ok installed',
                    'Summary': 'Library to manage UEFI variables',
                    'Version': '38-3.1+deb13u1'},
 'libefivar1t64': {'Architecture': 'amd64',
                   'Breaks': 'libefivar1 (<< 38-3.1+deb13u1)',
                   'Depends': 'libc6 (>= 2.38)',
                   'Description': 'Library to manage UEFI variables\n'
                                  ' Library to allow for the simple manipulation of UEFI '
                                  'variables.',
                   'Essential': 'no',
                   'Homepage': 'https://github.com/rhinstaller/efivar',
                   'Installed-Size': '226',
                   'Maintainer': 'Debian UEFI Maintainers <debian-efi@lists.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Provides': 'libefivar1 (= 38-3.1+deb13u1)',
                   'Replaces': 'libefivar1',
                   'Section': 'libs',
                   'Source': 'efivar',
                   'Status': 'install ok installed',
                   'Summary': 'Library to manage UEFI variables',
                   'Version': '38-3.1+deb13u1'},
 'libelf1t64': {'Architecture': 'amd64',
                'Breaks': 'libelf1 (<< 0.192-4)',
                'Depends': 'libc6 (>= 2.38), libzstd1 (>= 1.5.5), zlib1g (>= 1:1.1.4)',
                'Description': 'library to read and write ELF files\n'
                               ' The libelf1t64 package provides a shared library which allows '
                               'reading and\n'
                               ' writing ELF files on a high level.  Third party programs depend '
                               'on\n'
                               ' this package to read internals of ELF files.  The programs of '
                               'the\n'
                               ' elfutils package use it also to generate new ELF files.\n'
                               ' .\n'
                               ' This library is part of elfutils.',
                'Essential': 'no',
                'Homepage': 'https://sourceware.org/elfutils/',
                'Installed-Size': '1228',
                'Maintainer': 'Debian Elfutils Maintainers <debian-gcc@lists.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Provides': 'libelf1 (= 0.192-4)',
                'Replaces': 'libelf1',
                'Section': 'libs',
                'Source': 'elfutils',
                'Status': 'install ok installed',
                'Summary': 'library to read and write ELF files',
                'Version': '0.192-4'},
 'libestr0': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.14)',
              'Description': 'Helper functions for handling strings (lib)\n'
                             " The 'libestr' library contains some essential string manipulation\n"
                             ' functions and more, like escaping special characters.\n'
                             ' .\n'
                             ' This package contains the shared library.',
              'Essential': 'no',
              'Homepage': 'https://libestr.adiscon.com/',
              'Installed-Size': '31',
              'Maintainer': 'Florian Ernst <florian@debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'libestr',
              'Status': 'install ok installed',
              'Summary': 'Helper functions for handling strings (lib)',
              'Version': '0.1.11-2'},
 'libexpat1': {'Architecture': 'amd64',
               'Description': 'XML parsing C library - runtime library\n'
                              ' This package contains the runtime, shared library of expat, the C\n'
                              ' library for parsing XML. Expat is a stream-oriented parser in\n'
                              ' which an application registers handlers for things the parser\n'
                              ' might find in the XML document (like start tags).',
               'Essential': 'no',
               'Homepage': 'https://libexpat.github.io/',
               'Installed-Size': '427',
               'Maintainer': 'Laszlo Boszormenyi (GCS) <gcs@debian.org>',
               'Multi-Arch': 'same',
               'Pre-Depends': 'libc6 (>= 2.36)',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'expat',
               'Status': 'install ok installed',
               'Summary': 'XML parsing C library - runtime library',
               'Version': '2.9.0-1~deb13u1'},
 'libext2fs2t64': {'Architecture': 'amd64',
                   'Breaks': 'e2fslibs (<< 1.43.9-1~), libext2fs2 (<< 1.47.2-3)',
                   'Depends': 'libc6 (>= 2.38)',
                   'Description': 'ext2/ext3/ext4 file system libraries\n'
                                  ' The ext2, ext3 and ext4 file systems are successors of the '
                                  'original ext\n'
                                  ' ("extended") file system. They are the main file system types '
                                  'used for\n'
                                  ' hard disks on Debian and other Linux systems.\n'
                                  ' .\n'
                                  ' This package provides the ext2fs and e2p libraries, for '
                                  'userspace software\n'
                                  ' that directly accesses extended file systems. Programs that '
                                  'use libext2fs\n'
                                  ' include e2fsck, mke2fs, and tune2fs. Programs that use libe2p '
                                  'include\n'
                                  ' dumpe2fs, chattr, and lsattr.',
                   'Essential': 'no',
                   'Homepage': 'http://e2fsprogs.sourceforge.net',
                   'Installed-Size': '557',
                   'Maintainer': "Theodore Y. Ts'o <tytso@mit.edu>",
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Provides': 'e2fslibs (= 1.47.2-3+b12), libext2fs2 (= 1.47.2-3+b12)',
                   'Replaces': 'e2fslibs (<< 1.43.9-1~), libext2fs2',
                   'Section': 'libs',
                   'Source': 'e2fsprogs (1.47.2-3)',
                   'Status': 'install ok installed',
                   'Summary': 'ext2/ext3/ext4 file system libraries',
                   'Version': '1.47.2-3+b12'},
 'libfastjson4': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.38)',
                  'Description': 'fast json library for C\n'
                                 ' The libfastjson library is a fork from json-c with a focus on '
                                 'performance.\n'
                                 ' .\n'
                                 ' This package contains the shared library.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/rsyslog/libfastjson',
                  'Installed-Size': '80',
                  'Maintainer': 'Michael Biebl <biebl@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'libfastjson',
                  'Status': 'install ok installed',
                  'Summary': 'fast json library for C',
                  'Version': '1.2304.0-2'},
 'libfdisk1': {'Architecture': 'amd64',
               'Depends': 'libblkid1 (= 2.41.5-0+deb13u1), libc6 (>= 2.38), libuuid1 (= '
                          '2.41.5-0+deb13u1)',
               'Description': 'fdisk partitioning library\n'
                              ' The libfdisk library is used for manipulating partition tables. It '
                              'is\n'
                              ' the core of the fdisk, cfdisk, and sfdisk tools.',
               'Essential': 'no',
               'Homepage': 'https://github.com/util-linux/util-linux',
               'Installed-Size': '588',
               'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'util-linux',
               'Status': 'install ok installed',
               'Summary': 'fdisk partitioning library',
               'Version': '2.41.5-0+deb13u1'},
 'libffi8': {'Architecture': 'amd64',
             'Breaks': 'libffi8ubuntu1 (<< 3.4.2-1)',
             'Depends': 'libc6 (>= 2.34)',
             'Description': 'Foreign Function Interface library runtime\n'
                            ' A foreign function interface is the popular name for the interface '
                            'that\n'
                            ' allows code written in one language to call code written in another\n'
                            ' language.',
             'Essential': 'no',
             'Homepage': 'https://sourceware.org/libffi/',
             'Installed-Size': '72',
             'Maintainer': 'Debian GCC Maintainers <debian-gcc@lists.debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Provides': 'libffi8ubuntu1 (= 3.4.8-2)',
             'Replaces': 'libffi8ubuntu1 (<< 3.4.2-1)',
             'Section': 'libs',
             'Source': 'libffi',
             'Status': 'install ok installed',
             'Summary': 'Foreign Function Interface library runtime',
             'Version': '3.4.8-2'},
 'libfido2-1': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38), libcbor0.10 (>= 0.10.2), libssl3t64 (>= 3.0.0), '
                           'libudev1 (>= 183), zlib1g (>= 1:1.1.4)',
                'Description': 'library for generating and verifying FIDO 2.0 objects\n'
                               ' A library for communicating with a FIDO device over USB or NFC, '
                               'and for\n'
                               ' verifying attestation and assertion signatures. FIDO U2F (CTAP 1) '
                               'and FIDO\n'
                               ' 2.0 (CTAP 2) are supported.\n'
                               ' .\n'
                               ' This package contains the library.',
                'Essential': 'no',
                'Homepage': 'https://developers.yubico.com/libfido2/',
                'Installed-Size': '250',
                'Maintainer': 'Debian Authentication Maintainers '
                              '<pkg-auth-maintainers@lists.alioth.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'libfido2 (1.15.0-1)',
                'Status': 'install ok installed',
                'Summary': 'library for generating and verifying FIDO 2.0 objects',
                'Version': '1.15.0-1+b1'},
 'libfreetype6': {'Architecture': 'amd64',
                  'Depends': 'libbrotli1 (>= 0.6.0), libbz2-1.0, libc6 (>= 2.33), libpng16-16t64 '
                             '(>= 1.6.46), zlib1g (>= 1:1.1.4)',
                  'Description': 'FreeType 2 font engine, shared library files\n'
                                 ' The FreeType project is a team of volunteers who develop free,\n'
                                 ' portable and high-quality software solutions for digital '
                                 'typography.\n'
                                 ' They specifically target embedded systems and focus on '
                                 'providing small,\n'
                                 ' efficient and ubiquitous products.\n'
                                 ' .\n'
                                 ' The FreeType 2 library is their new software font engine.  It '
                                 'has been\n'
                                 ' designed to provide the following important features:\n'
                                 '  * A universal and simple API to manage font files\n'
                                 '  * Support for several font formats through loadable modules\n'
                                 '  * High-quality anti-aliasing\n'
                                 '  * High portability & performance\n'
                                 ' .\n'
                                 ' Supported font formats include:\n'
                                 '  * TrueType files (.ttf) and collections (.ttc)\n'
                                 '  * Type 1 font files both in ASCII (.pfa) or binary (.pfb) '
                                 'format\n'
                                 '  * Type 1 Multiple Master fonts.  The FreeType 2 API also '
                                 'provides\n'
                                 '    routines to manage design instances easily\n'
                                 '  * Type 1 CID-keyed fonts\n'
                                 '  * OpenType/CFF (.otf) fonts\n'
                                 '  * CFF/Type 2 fonts\n'
                                 '  * Adobe CEF fonts (.cef), used to embed fonts in SVG documents '
                                 'with\n'
                                 '    the Adobe SVG viewer plugin.\n'
                                 '  * Windows FNT/FON bitmap fonts\n'
                                 ' .\n'
                                 ' This package contains the files needed to run programs that use '
                                 'the\n'
                                 ' FreeType 2 library.',
                  'Essential': 'no',
                  'Homepage': 'https://freetype.org',
                  'Installed-Size': '963',
                  'Maintainer': 'Hugh McMaster <hmc@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'freetype',
                  'Status': 'install ok installed',
                  'Summary': 'FreeType 2 font engine, shared library files',
                  'Version': '2.13.3+dfsg-1+deb13u2'},
 'libfstrm0': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.38)',
               'Description': 'Frame Streams (fstrm) library\n'
                              ' Frame Streams is a light weight, binary clean protocol that allows '
                              'for the\n'
                              ' transport of arbitrarily encoded data payload sequences with '
                              'minimal framing\n'
                              ' overhead -- just four bytes per data frame. Frame Streams does not '
                              'specify an\n'
                              ' encoding format for data frames and can be used with any data '
                              'serialization\n'
                              ' format that produces byte sequences, such as Protocol Buffers, '
                              'XML, JSON,\n'
                              ' MessagePack, YAML, etc. Frame Streams can be used as both a '
                              'streaming\n'
                              ' transport over a reliable byte stream socket (TCP sockets, TLS '
                              'connections,\n'
                              ' AF_UNIX sockets, etc.) for data in motion as well as a file format '
                              'for data\n'
                              ' at rest. A "Content Type" header identifies the type of payload '
                              'being carried\n'
                              ' over an individual Frame Stream and allows cooperating programs to '
                              'determine\n'
                              ' how to interpret a given sequence of data payloads.\n'
                              ' .\n'
                              ' This is the "fstrm" implementation of Frame Streams in C.\n'
                              ' .\n'
                              ' This package contains the shared library.',
               'Essential': 'no',
               'Homepage': 'https://github.com/farsightsec/fstrm',
               'Installed-Size': '71',
               'Maintainer': 'Robert Edmonds <edmonds@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'fstrm (0.6.1-1)',
               'Status': 'install ok installed',
               'Summary': 'Frame Streams (fstrm) library',
               'Version': '0.6.1-1+b3'},
 'libfuse3-4': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38)',
                'Description': 'Filesystem in Userspace (library) (3.x version)\n'
                               ' Filesystem in Userspace (FUSE) is a simple interface for '
                               'userspace programs to\n'
                               ' export a virtual filesystem to the Linux kernel. It also aims to '
                               'provide a\n'
                               ' secure method for non privileged users to create and mount their '
                               'own filesystem\n'
                               ' implementations.\n'
                               ' .\n'
                               ' This package contains the shared library.',
                'Essential': 'no',
                'Homepage': 'https://github.com/libfuse/libfuse/wiki',
                'Installed-Size': '325',
                'Maintainer': 'Laszlo Boszormenyi (GCS) <gcs@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'fuse3',
                'Status': 'install ok installed',
                'Suggests': 'fuse3',
                'Summary': 'Filesystem in Userspace (library) (3.x version)',
                'Version': '3.17.2-3'},
 'libgcc-s1': {'Architecture': 'amd64',
               'Depends': 'gcc-14-base (= 14.2.0-19), libc6 (>= 2.35)',
               'Description': 'GCC support library\n'
                              ' Shared version of the support library, a library of internal '
                              'subroutines\n'
                              ' that GCC uses to overcome shortcomings of particular machines, or\n'
                              ' special needs for some languages.',
               'Essential': 'no',
               'Homepage': 'http://gcc.gnu.org/',
               'Installed-Size': '197',
               'Maintainer': 'Debian GCC Maintainers <debian-gcc@lists.debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'yes',
               'Provides': 'libgcc1 (= 1:14.2.0-19)',
               'Replaces': 'libgcc1 (<< 1:10)',
               'Section': 'libs',
               'Source': 'gcc-14',
               'Status': 'install ok installed',
               'Summary': 'GCC support library',
               'Version': '14.2.0-19'},
 'libgcrypt20': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libgpg-error0 (>= 1.50)',
                 'Description': 'LGPL Crypto library - runtime library\n'
                                ' libgcrypt contains cryptographic functions.  Many important '
                                'free\n'
                                ' ciphers, hash algorithms and public key signing algorithms have '
                                'been\n'
                                ' implemented:\n'
                                ' .\n'
                                ' Arcfour, Blowfish, CAST5, DES, AES, Twofish, Serpent, rfc2268 '
                                '(rc2), SEED,\n'
                                ' Poly1305, Camellia, ChaCha20, IDEA, Salsa, SM4, Blake-2, CRC, '
                                'MD2, MD4, MD5,\n'
                                ' RIPE-MD160, SM3, SHA-1, SHA-256, SHA-512, SHA3-224, SHA3-256, '
                                'SHA3-384,\n'
                                ' SHA3-512, SHAKE128, SHAKE256, Tiger, Whirlpool, DSA, DSA2, '
                                'ElGamal, RSA, ECC\n'
                                ' (Curve25519, sec256k1, GOST R 34.10-2001 and GOST R 34.10-2012, '
                                'etc.)',
                 'Essential': 'no',
                 'Homepage': 'https://gnupg.org/software/libgcrypt/',
                 'Installed-Size': '1999',
                 'Maintainer': 'Debian GnuTLS Maintainers '
                               '<pkg-gnutls-maint@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Status': 'install ok installed',
                 'Suggests': 'rng-tools',
                 'Summary': 'LGPL Crypto library - runtime library',
                 'Version': '1.11.0-7+deb13u1'},
 'libgdbm-compat4t64': {'Architecture': 'amd64',
                        'Breaks': 'libgdbm-compat4 (<< 1.24-2)',
                        'Depends': 'libc6 (>= 2.33), libgdbm6t64 (>= 1.16)',
                        'Description': 'GNU dbm database routines (legacy support runtime '
                                       'version) \n'
                                       " GNU dbm ('gdbm') is a library of database functions that "
                                       'use extendible\n'
                                       " hashing and works similarly to the standard UNIX 'dbm' "
                                       'functions.\n'
                                       ' .\n'
                                       " The basic use of 'gdbm' is to store key/data pairs in a "
                                       'data file, thus\n'
                                       " providing a persistent version of the 'dictionary' "
                                       'Abstract Data Type\n'
                                       " ('hash' to perl programmers).\n"
                                       ' This package includes library files, required to run old '
                                       'programs,\n'
                                       " that use legacy 'dbm' interface. For new programs, please "
                                       'use modern\n'
                                       ' interface, provided by libgdbm6t64 and libgdbm-dev.',
                        'Essential': 'no',
                        'Homepage': 'https://gnu.org/software/gdbm',
                        'Installed-Size': '75',
                        'Maintainer': 'Nicolas Mora <babelouest@debian.org>',
                        'Multi-Arch': 'same',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Provides': 'libgdbm-compat4 (= 1.24-2)',
                        'Replaces': 'libgdbm-compat4',
                        'Section': 'libs',
                        'Source': 'gdbm',
                        'Status': 'install ok installed',
                        'Summary': 'GNU dbm database routines (legacy support runtime version) ',
                        'Version': '1.24-2'},
 'libgdbm6t64': {'Architecture': 'amd64',
                 'Breaks': 'libgdbm6 (<< 1.24-2)',
                 'Depends': 'libc6 (>= 2.34)',
                 'Description': 'GNU dbm database routines (runtime version) \n'
                                " GNU dbm ('gdbm') is a library of database functions that use "
                                'extendible\n'
                                " hashing and works similarly to the standard UNIX 'dbm' "
                                'functions.\n'
                                ' .\n'
                                " The basic use of 'gdbm' is to store key/data pairs in a data "
                                'file, thus\n'
                                " providing a persistent version of the 'dictionary' Abstract Data "
                                'Type\n'
                                " ('hash' to perl programmers).",
                 'Essential': 'no',
                 'Homepage': 'https://gnu.org/software/gdbm',
                 'Installed-Size': '138',
                 'Maintainer': 'Nicolas Mora <babelouest@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'libgdbm6 (= 1.24-2)',
                 'Replaces': 'libgdbm6',
                 'Section': 'libs',
                 'Source': 'gdbm',
                 'Status': 'install ok installed',
                 'Suggests': 'gdbm-l10n (= 1.24-2)',
                 'Summary': 'GNU dbm database routines (runtime version) ',
                 'Version': '1.24-2'},
 'libglib2.0-0t64': {'Architecture': 'amd64',
                     'Breaks': 'glib-networking-tests (<< 2.70.0~), gnome-keyring (<< 40.0-3~), '
                               'gnome-shell (<< 44.9-2~), libedataserver-1.2-26 (<< 3.44.3-2~), '
                               'libgladeui-2-6 (<< 3.22.2), libglib2.0-0 (<< 2.80.0-7~), '
                               'libsoup2.4-tests (<< 2.72.0-3~)',
                     'Depends': 'libatomic1 (>= 4.8), libc6 (>= 2.38), libffi8 (>= 3.4), libmount1 '
                                '(>= 2.40~rc2), libpcre2-8-0 (>= 10.22), libselinux1 (>= 3.1~), '
                                'zlib1g (>= 1:1.2.2)',
                     'Description': 'GLib library of C routines\n'
                                    ' GLib is a library containing many useful C routines for '
                                    'things such\n'
                                    ' as trees, hashes, lists, and strings.  It is a useful '
                                    'general-purpose\n'
                                    ' C library used by projects such as GTK+, GIMP, and GNOME.\n'
                                    ' .\n'
                                    ' This package contains the shared libraries.',
                     'Essential': 'no',
                     'Homepage': 'https://gitlab.gnome.org/GNOME/glib',
                     'Installed-Size': '4449',
                     'Maintainer': 'Debian GNOME Maintainers '
                                   '<pkg-gnome-maintainers@lists.alioth.debian.org>',
                     'Multi-Arch': 'same',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Provides': 'libgio-2.0-0 (= 2.84.4-3~deb13u5), libglib-2.0-0 (= '
                                 '2.84.4-3~deb13u5), libglib2.0-0 (= 2.84.4-3~deb13u5), '
                                 'libgmodule-2.0-0 (= 2.84.4-3~deb13u5), libgobject-2.0-0 (= '
                                 '2.84.4-3~deb13u5), libgthread-2.0-0 (= 2.84.4-3~deb13u5)',
                     'Recommends': 'libglib2.0-data, shared-mime-info, xdg-user-dirs',
                     'Replaces': 'libglib2.0-0 (<< 2.80.0-7~)',
                     'Section': 'libs',
                     'Source': 'glib2.0',
                     'Status': 'install ok installed',
                     'Suggests': 'low-memory-monitor',
                     'Summary': 'GLib library of C routines',
                     'Version': '2.84.4-3~deb13u5'},
 'libgmp10': {'Architecture': 'amd64',
              'Breaks': 'postgresql-pgmp (<< 1.0.3-1)',
              'Depends': 'libc6 (>= 2.38)',
              'Description': 'Multiprecision arithmetic library\n'
                             " GNU MP is a programmer's library for arbitrary precision\n"
                             ' arithmetic (ie, a bignum package).  It can operate on signed\n'
                             ' integer, rational, and floating point numeric types.\n'
                             ' .\n'
                             ' It has a rich set of functions, and the functions have a regular\n'
                             ' interface.',
              'Essential': 'no',
              'Homepage': 'https://gmplib.org/',
              'Installed-Size': '882',
              'Maintainer': 'Debian Science Maintainers '
                            '<debian-science-maintainers@lists.alioth.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'gmp',
              'Status': 'install ok installed',
              'Summary': 'Multiprecision arithmetic library',
              'Version': '2:6.3.0+dfsg-3'},
 'libgnutls30t64': {'Architecture': 'amd64',
                    'Breaks': 'libgnutls30 (<< 3.8.9-3+deb13u4)',
                    'Depends': 'libc6 (>= 2.38), libgmp10 (>= 2:6.3.0+dfsg), libhogweed6t64 (>= '
                               '3.10), libidn2-0 (>= 2.0.0), libnettle8t64 (>= 3.10), libp11-kit0 '
                               '(>= 0.25.1), libtasn1-6 (>= 4.14), libunistring5 (>= 1.1)',
                    'Description': 'GNU TLS library - main runtime library\n'
                                   ' GnuTLS is a portable library which implements the Transport '
                                   'Layer\n'
                                   ' Security (TLS 1.0, 1.1, 1.2, 1.3) and Datagram\n'
                                   ' Transport Layer Security (DTLS 1.0, 1.2) protocols.\n'
                                   ' .\n'
                                   ' GnuTLS features support for:\n'
                                   '  - certificate path validation, as well as DANE and trust on '
                                   'first use.\n'
                                   '  - the Online Certificate Status Protocol (OCSP).\n'
                                   '  - public key methods, including RSA and Elliptic curves, as '
                                   'well as password\n'
                                   '    and key authentication methods such as SRP and PSK '
                                   'protocols.\n'
                                   '  - all the strong encryption algorithms, including AES and '
                                   'Camellia.\n'
                                   '  - CPU-assisted cryptography with VIA padlock and AES-NI '
                                   'instruction sets.\n'
                                   '  - HSMs and cryptographic tokens, via PKCS #11.\n'
                                   ' .\n'
                                   ' This package contains the main runtime library.',
                    'Essential': 'no',
                    'Homepage': 'https://www.gnutls.org/',
                    'Installed-Size': '3504',
                    'Maintainer': 'Debian GnuTLS Maintainers '
                                  '<pkg-gnutls-maint@lists.alioth.debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'libgnutls30 (= 3.8.9-3+deb13u4)',
                    'Replaces': 'libgnutls30',
                    'Section': 'libs',
                    'Source': 'gnutls28',
                    'Status': 'install ok installed',
                    'Suggests': 'gnutls-bin',
                    'Summary': 'GNU TLS library - main runtime library',
                    'Version': '3.8.9-3+deb13u4'},
 'libgpg-error0': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.38)',
                   'Description': 'GnuPG development runtime library\n'
                                  ' Library that defines common error values, messages, and '
                                  'common\n'
                                  ' runtime functionality for all GnuPG components.  Among these '
                                  'are GPG,\n'
                                  ' GPGSM, GPGME, GPG-Agent, libgcrypt, pinentry, SmartCard Daemon '
                                  'and\n'
                                  ' possibly more in the future.\n'
                                  ' .\n'
                                  ' It will likely be renamed "gpgrt" in the future.',
                   'Essential': 'no',
                   'Homepage': 'https://www.gnupg.org/related_software/libgpg-error/',
                   'Installed-Size': '208',
                   'Maintainer': 'Debian GnuPG Maintainers '
                                 '<pkg-gnupg-maint@lists.alioth.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Recommends': 'libgpg-error-l10n',
                   'Section': 'libs',
                   'Source': 'libgpg-error',
                   'Status': 'install ok installed',
                   'Summary': 'GnuPG development runtime library',
                   'Version': '1.51-4'},
 'libgpm2': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38)',
             'Description': 'General Purpose Mouse - shared library\n'
                            ' This package provides a library that handles mouse requests\n'
                            ' and delivers them to applications. See the description for the '
                            "'gpm'\n"
                            ' package for more information.',
             'Essential': 'no',
             'Homepage': 'https://nico.schottelius.org/software/gpm/',
             'Installed-Size': '45',
             'Maintainer': 'Axel Beckert <abe@debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'gpm (1.20.7-11)',
             'Status': 'install ok installed',
             'Suggests': 'gpm',
             'Summary': 'General Purpose Mouse - shared library',
             'Version': '1.20.7-11+b2'},
 'libgssapi-krb5-2': {'Architecture': 'amd64',
                      'Depends': 'libkrb5-3 (= 1.21.3-5+deb13u2), libc6 (>= 2.38), libcom-err2 (>= '
                                 '1.43.9), libk5crypto3 (>= 1.20), libkrb5support0 (= '
                                 '1.21.3-5+deb13u2)',
                      'Description': 'MIT Kerberos runtime libraries - krb5 GSS-API Mechanism\n'
                                     ' Kerberos is a system for authenticating users and services '
                                     'on a network.\n'
                                     ' Kerberos is a trusted third-party service.  That means that '
                                     'there is a\n'
                                     ' third party (the Kerberos server) that is trusted by all '
                                     'the entities on\n'
                                     ' the network (users and services, usually called '
                                     '"principals").\n'
                                     ' .\n'
                                     ' This is the MIT reference implementation of Kerberos V5.\n'
                                     ' .\n'
                                     ' This package contains the runtime library for the MIT '
                                     'Kerberos\n'
                                     ' implementation of GSS-API used by applications and Kerberos '
                                     'clients.',
                      'Essential': 'no',
                      'Homepage': 'https://web.mit.edu/kerberos/',
                      'Installed-Size': '434',
                      'Maintainer': 'Sam Hartman <hartmans@debian.org>',
                      'Multi-Arch': 'same',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Section': 'libs',
                      'Source': 'krb5',
                      'Status': 'install ok installed',
                      'Suggests': 'krb5-doc, krb5-user',
                      'Summary': 'MIT Kerberos runtime libraries - krb5 GSS-API Mechanism',
                      'Version': '1.21.3-5+deb13u2'},
 'libhogweed6t64': {'Architecture': 'amd64',
                    'Breaks': 'libhogweed6 (<< 3.10.1-1)',
                    'Depends': 'libc6 (>= 2.14), libgmp10 (>= 2:6.3.0+dfsg), libnettle8t64',
                    'Description': 'low level cryptographic library (public-key cryptos)\n'
                                   ' Nettle is a cryptographic library that is designed to fit '
                                   'easily in more or\n'
                                   ' less any context: In crypto toolkits for object-oriented '
                                   'languages (C++,\n'
                                   ' Python, Pike, ...), in applications like LSH or GNUPG, or '
                                   'even in kernel\n'
                                   ' space.\n'
                                   ' .\n'
                                   ' It tries to solve a problem of providing a common set of '
                                   'cryptographic\n'
                                   ' algorithms for higher-level applications by implementing a\n'
                                   ' context-independent set of cryptographic algorithms. In that '
                                   'light, Nettle\n'
                                   " doesn't do any memory allocation or I/O, it simply provides "
                                   'the\n'
                                   ' cryptographic algorithms for the application to use in any '
                                   'environment and\n'
                                   ' in any way it needs.\n'
                                   ' .\n'
                                   ' This package contains the asymmetric cryptographic '
                                   'algorithms, which,\n'
                                   ' require the GNU multiple precision arithmetic library '
                                   '(libgmp) for\n'
                                   ' their large integer computations.',
                    'Essential': 'no',
                    'Homepage': 'https://www.lysator.liu.se/~nisse/nettle/',
                    'Installed-Size': '483',
                    'Maintainer': 'Magnus Holmgren <holmgren@debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'libhogweed6 (= 3.10.1-1)',
                    'Replaces': 'libhogweed6',
                    'Section': 'libs',
                    'Source': 'nettle',
                    'Status': 'install ok installed',
                    'Summary': 'low level cryptographic library (public-key cryptos)',
                    'Version': '3.10.1-1'},
 'libidn2-0': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.14), libunistring5 (>= 1.1)',
               'Description': 'Internationalized domain names (IDNA2008/TR46) library\n'
                              ' Libidn2 implements the revised algorithm for internationalized '
                              'domain\n'
                              ' names called IDNA2008/TR46.\n'
                              ' .\n'
                              ' This package contains runtime libraries.',
               'Essential': 'no',
               'Homepage': 'https://www.gnu.org/software/libidn/#libidn2',
               'Installed-Size': '446',
               'Maintainer': 'Debian Libidn team <help-libidn@gnu.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'libidn2',
               'Status': 'install ok installed',
               'Summary': 'Internationalized domain names (IDNA2008/TR46) library',
               'Version': '2.3.8-2'},
 'libip4tc2': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.14)',
               'Description': 'netfilter libip4tc library\n'
                              ' The iptables/xtables framework has been replaced by nftables. You '
                              'should\n'
                              ' consider migrating now.\n'
                              ' .\n'
                              ' This package contains the user-space iptables (IPv4) C library '
                              'from the\n'
                              ' Netfilter xtables framework.\n'
                              ' .\n'
                              ' iptables IPv4 ruleset ADT and kernel interface.\n'
                              ' .\n'
                              ' This library has been considered private for years (and still is), '
                              'in the\n'
                              ' sense of changing symbols and backward compatibility not '
                              'guaranteed.',
               'Essential': 'no',
               'Homepage': 'https://www.netfilter.org/',
               'Installed-Size': '66',
               'Maintainer': 'Debian Netfilter Packaging Team '
                             '<team+pkg-netfilter-team@tracker.debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'iptables',
               'Status': 'install ok installed',
               'Summary': 'netfilter libip4tc library',
               'Version': '1.8.11-2'},
 'libip6tc2': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.14)',
               'Description': 'netfilter libip6tc library\n'
                              ' The iptables/xtables framework has been replaced by nftables. You '
                              'should\n'
                              ' consider migrating now.\n'
                              ' .\n'
                              ' This package contains the user-space iptables (IPv6) C library '
                              'from the\n'
                              ' Netfilter xtables framework.\n'
                              ' .\n'
                              ' iptables IPv6 ruleset ADT and kernel interface.\n'
                              ' .\n'
                              ' This library has been considered private for years (and still is), '
                              'in the\n'
                              ' sense of changing symbols and backward compatibility not '
                              'guaranteed.',
               'Essential': 'no',
               'Homepage': 'https://www.netfilter.org/',
               'Installed-Size': '66',
               'Maintainer': 'Debian Netfilter Packaging Team '
                             '<team+pkg-netfilter-team@tracker.debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'iptables',
               'Status': 'install ok installed',
               'Summary': 'netfilter libip6tc library',
               'Version': '1.8.11-2'},
 'libjemalloc2': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.34), libgcc-s1 (>= 3.3), libstdc++6 (>= 4.4)',
                  'Description': 'general-purpose scalable concurrent malloc(3) implementation\n'
                                 ' A library providing a malloc(3) implementation for '
                                 'multi-threaded processes on\n'
                                 ' multi-processor systems.\n'
                                 ' .\n'
                                 ' Notable features are reduced lock contention, predictable low '
                                 'fragmentation,\n'
                                 ' and introspection with heap profiling.',
                  'Essential': 'no',
                  'Homepage': 'https://jemalloc.net/',
                  'Installed-Size': '876',
                  'Maintainer': 'Faidon Liambotis <paravoid@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'jemalloc',
                  'Status': 'install ok installed',
                  'Summary': 'general-purpose scalable concurrent malloc(3) implementation',
                  'Version': '5.3.0-3'},
 'libjson-c5': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38)',
                'Description': 'JSON manipulation library - shared library\n'
                               ' This library allows you to easily construct JSON objects in C,\n'
                               ' output them as JSON formatted strings and parse JSON formatted\n'
                               ' strings back into the C representation of JSON objects.',
                'Essential': 'no',
                'Homepage': 'https://github.com/json-c/json-c/wiki',
                'Installed-Size': '112',
                'Maintainer': 'Nicolas Mora <babelouest@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'json-c',
                'Status': 'install ok installed',
                'Summary': 'JSON manipulation library - shared library',
                'Version': '0.18+ds-1'},
 'libk5crypto3': {'Architecture': 'amd64',
                  'Breaks': 'libgssapi-krb5-2 (<= 1.18~), libkrb5-3 (<= 1.18~)',
                  'Depends': 'libc6 (>= 2.38), libkrb5support0 (= 1.21.3-5+deb13u2)',
                  'Description': 'MIT Kerberos runtime libraries - Crypto Library\n'
                                 ' Kerberos is a system for authenticating users and services on a '
                                 'network.\n'
                                 ' Kerberos is a trusted third-party service.  That means that '
                                 'there is a\n'
                                 ' third party (the Kerberos server) that is trusted by all the '
                                 'entities on\n'
                                 ' the network (users and services, usually called "principals").\n'
                                 ' .\n'
                                 ' This is the MIT reference implementation of Kerberos V5.\n'
                                 ' .\n'
                                 ' This package contains the runtime cryptography libraries used '
                                 'by\n'
                                 ' applications and Kerberos clients.',
                  'Essential': 'no',
                  'Homepage': 'https://web.mit.edu/kerberos/',
                  'Installed-Size': '266',
                  'Maintainer': 'Sam Hartman <hartmans@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'krb5',
                  'Status': 'install ok installed',
                  'Suggests': 'krb5-doc, krb5-user',
                  'Summary': 'MIT Kerberos runtime libraries - Crypto Library',
                  'Version': '1.21.3-5+deb13u2'},
 'libkeyutils1': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.14)',
                  'Description': 'Linux Key Management Utilities (library)\n'
                                 ' Keyutils is a set of utilities for managing the key retention '
                                 'facility in the\n'
                                 ' kernel, which can be used by filesystems, block devices and '
                                 'more to gain and\n'
                                 ' retain the authorization and encryption keys required to '
                                 'perform secure\n'
                                 ' operations.\n'
                                 ' .\n'
                                 ' This package provides a wrapper library for the key management '
                                 'facility system\n'
                                 ' calls.',
                  'Essential': 'no',
                  'Homepage': 'https://git.kernel.org/pub/scm/linux/kernel/git/dhowells/keyutils.git',
                  'Installed-Size': '41',
                  'Maintainer': 'Christian Kastner <ckk@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'keyutils',
                  'Status': 'install ok installed',
                  'Summary': 'Linux Key Management Utilities (library)',
                  'Version': '1.6.3-6'},
 'libklibc': {'Architecture': 'amd64',
              'Description': 'minimal libc subset for use with initramfs\n'
                             ' klibc is intended to be a minimalistic libc subset for use with\n'
                             ' initramfs.  It is deliberately written for small size, minimal\n'
                             ' entanglement, and portability, not speed.  It is definitely a work '
                             'in\n'
                             ' progress, and a lot of things are still missing.',
              'Essential': 'no',
              'Homepage': 'https://git.kernel.org/cgit/libs/klibc/klibc.git',
              'Installed-Size': '98',
              'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'klibc',
              'Status': 'install ok installed',
              'Summary': 'minimal libc subset for use with initramfs',
              'Version': '2.0.14-1'},
 'libkmod2': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38), libssl3t64 (>= 3.0.0)',
              'Description': 'libkmod shared library\n'
                             ' This library provides an API for insertion, removal, configuration '
                             'and\n'
                             ' listing of kernel modules.',
              'Essential': 'no',
              'Installed-Size': '144',
              'Maintainer': "Marco d'Itri <md@linux.it>",
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'kmod',
              'Status': 'install ok installed',
              'Summary': 'libkmod shared library',
              'Version': '34.2-2'},
 'libkrb5-3': {'Architecture': 'amd64',
               'Breaks': 'libapache2-mod-auth-kerb (<= 5.4-2.4)',
               'Depends': 'libkrb5support0 (= 1.21.3-5+deb13u2), libc6 (>= 2.38), libcom-err2 (>= '
                          '1.43.9), libk5crypto3 (>= 1.20), libkeyutils1 (>= 1.5.9), libssl3t64 '
                          '(>= 3.0.0)',
               'Description': 'MIT Kerberos runtime libraries\n'
                              ' Kerberos is a system for authenticating users and services on a '
                              'network.\n'
                              ' Kerberos is a trusted third-party service.  That means that there '
                              'is a\n'
                              ' third party (the Kerberos server) that is trusted by all the '
                              'entities on\n'
                              ' the network (users and services, usually called "principals").\n'
                              ' .\n'
                              ' This is the MIT reference implementation of Kerberos V5.\n'
                              ' .\n'
                              ' This package contains the runtime library for the main Kerberos v5 '
                              'API\n'
                              ' used by applications and Kerberos clients.',
               'Essential': 'no',
               'Homepage': 'https://web.mit.edu/kerberos/',
               'Installed-Size': '1074',
               'Maintainer': 'Sam Hartman <hartmans@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Recommends': 'krb5-locales',
               'Section': 'libs',
               'Source': 'krb5',
               'Status': 'install ok installed',
               'Suggests': 'krb5-doc, krb5-user',
               'Summary': 'MIT Kerberos runtime libraries',
               'Version': '1.21.3-5+deb13u2'},
 'libkrb5support0': {'Architecture': 'amd64',
                     'Breaks': 'krb5-admin-server (<< 1.20.1-4~), krb5-kdc (<< 1.20.1-4~), '
                               'krb5-pkinit (<< 1.20.1-4~), krb5-user (<< 1.20.1-4~), '
                               'libgssapi-krb5-2 (<< 1.20), libk5crypto3 (<< 1.20.1-4~), '
                               'libkadm5clnt-mit9 (<< 1.13~alpha1-1), libkadm5srv-mit12 (<< '
                               '1.20.1-4~), libkadm5srv-mit9 (<< 1.13~alpha1-1), libkdb5-10t64 (<< '
                               '1.20.1-4~), libkdb5-8 (<< 1.16), libkrb5-3 (<< 1.20.1-4~)',
                     'Depends': 'libc6 (>= 2.38)',
                     'Description': 'MIT Kerberos runtime libraries - Support library\n'
                                    ' Kerberos is a system for authenticating users and services '
                                    'on a network.\n'
                                    ' Kerberos is a trusted third-party service.  That means that '
                                    'there is a\n'
                                    ' third party (the Kerberos server) that is trusted by all the '
                                    'entities on\n'
                                    ' the network (users and services, usually called '
                                    '"principals").\n'
                                    ' .\n'
                                    ' This is the MIT reference implementation of Kerberos V5.\n'
                                    ' .\n'
                                    ' This package contains an internal runtime support library '
                                    'used by other\n'
                                    ' Kerberos libraries.',
                     'Essential': 'no',
                     'Homepage': 'https://web.mit.edu/kerberos/',
                     'Installed-Size': '137',
                     'Maintainer': 'Sam Hartman <hartmans@debian.org>',
                     'Multi-Arch': 'same',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'libs',
                     'Source': 'krb5',
                     'Status': 'install ok installed',
                     'Summary': 'MIT Kerberos runtime libraries - Support library',
                     'Version': '1.21.3-5+deb13u2'},
 'liblastlog2-2': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.38), libsqlite3-0 (>= 3.5.9)',
                   'Description': 'lastlog2 database shared library\n'
                                  ' Y2038 safe lastlog database implementation, library files.',
                   'Essential': 'no',
                   'Homepage': 'https://github.com/util-linux/util-linux',
                   'Installed-Size': '75',
                   'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'util-linux',
                   'Status': 'install ok installed',
                   'Summary': 'lastlog2 database shared library',
                   'Version': '2.41.5-0+deb13u1'},
 'libldap2': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38), libsasl2-2 (>= 2.1.28+dfsg1), libssl3t64 (>= 3.0.0)',
              'Description': 'OpenLDAP libraries\n'
                             ' These are the run-time libraries for the OpenLDAP (Lightweight '
                             'Directory\n'
                             ' Access Protocol) servers and clients.',
              'Essential': 'no',
              'Homepage': 'https://www.openldap.org/',
              'Installed-Size': '576',
              'Maintainer': 'Debian OpenLDAP Maintainers '
                            '<pkg-openldap-devel@lists.alioth.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Recommends': 'libldap-common',
              'Section': 'libs',
              'Source': 'openldap',
              'Status': 'install ok installed',
              'Summary': 'OpenLDAP libraries',
              'Version': '2.6.10+dfsg-1'},
 'liblmdb0': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38)',
              'Description': 'Lightning Memory-Mapped Database shared library\n'
                             ' This package contains the LMDB shared library.\n'
                             ' .\n'
                             ' Lighting Memory-Mapped Database (LMDB) is an ultra-fast, '
                             'ultra-compact\n'
                             ' key-value embedded data store developed for the OpenLDAP Project.  '
                             'It uses\n'
                             ' memory-mapped files, so it has the read performance of a pure '
                             'in-memory\n'
                             ' database while still offering the persistence of standard '
                             'disk-based\n'
                             ' databases, and is only limited to the size of the virtual address '
                             'space, (it\n'
                             ' is not limited to the size of physical RAM).',
              'Essential': 'no',
              'Homepage': 'https://symas.com/mdb/',
              'Installed-Size': '104',
              'Maintainer': 'LMDB <lmdb@packages.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'lmdb (0.9.31-1)',
              'Status': 'install ok installed',
              'Summary': 'Lightning Memory-Mapped Database shared library',
              'Version': '0.9.31-1+b2'},
 'liblognorm5': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libestr0 (>= 0.1.0), libfastjson4 (>= 0.99.3)',
                 'Description': 'log normalizing library\n'
                                ' Liblognorm is an event and log normalization library that is '
                                'capable of\n'
                                ' real-time processing. It provides the capability to normalize '
                                'events to\n'
                                ' a set of standard formats.\n'
                                ' .\n'
                                ' This package contains the shared library.',
                 'Essential': 'no',
                 'Homepage': 'https://www.liblognorm.com/',
                 'Installed-Size': '173',
                 'Maintainer': 'Florian Ernst <florian@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'liblognorm',
                 'Status': 'install ok installed',
                 'Summary': 'log normalizing library',
                 'Version': '2.0.6-5'},
 'liblsof0': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.34), libselinux1 (>= 3.1~)',
              'Description': 'utility to list open files (shared library)\n'
                             ' Lsof is a Unix-specific diagnostic tool.  Its name stands\n'
                             ' for LiSt Open Files, and it does just that.  It lists\n'
                             ' information about any files that are open, by processes\n'
                             ' currently running on the system.\n'
                             ' .\n'
                             ' This package contains the shared libraries used by the tool.',
              'Essential': 'no',
              'Homepage': 'https://github.com/lsof-org/lsof',
              'Installed-Size': '229',
              'Maintainer': 'Andres Salomon <dilinger@debian.org>',
              'Multi-Arch': 'no',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'lsof',
              'Status': 'install ok installed',
              'Summary': 'utility to list open files (shared library)',
              'Version': '4.99.4+dfsg-2'},
 'liblz4-1': {'Architecture': 'amd64',
              'Breaks': 'liblz4-1a',
              'Depends': 'libc6 (>= 2.14), libxxhash0 (>= 0.6.5)',
              'Description': 'Fast LZ compression algorithm library - runtime\n'
                             ' LZ4 is a very fast lossless compression algorithm, providing '
                             'compression speed\n'
                             ' at 400 MB/s per core, scalable with multi-cores CPU. It also '
                             'features an\n'
                             ' extremely fast decoder, with speed in multiple GB/s per core, '
                             'typically\n'
                             ' reaching RAM speed limits on multi-core systems.\n'
                             ' .\n'
                             ' This package includes the shared library.',
              'Essential': 'no',
              'Homepage': 'https://github.com/lz4/lz4',
              'Installed-Size': '173',
              'Maintainer': 'Nobuhiro Iwamatsu <iwamatsu@debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Replaces': 'liblz4-1a',
              'Section': 'libs',
              'Source': 'lz4',
              'Status': 'install ok installed',
              'Summary': 'Fast LZ compression algorithm library - runtime',
              'Version': '1.10.0-4'},
 'liblzma5': {'Architecture': 'amd64',
              'Breaks': 'liblzma2 (<< 5.1.1alpha+20110809-3~)',
              'Depends': 'libc6 (>= 2.34)',
              'Description': 'XZ-format compression library\n'
                             ' XZ is the successor to the Lempel-Ziv/Markov-chain Algorithm\n'
                             ' compression format, which provides memory-hungry but powerful\n'
                             ' compression (often better than bzip2) and fast, easy '
                             'decompression.\n'
                             ' .\n'
                             ' The native format of liblzma is XZ; it also supports raw '
                             '(headerless)\n'
                             " streams and the older LZMA format used by lzma. (For 7-Zip's "
                             'related\n'
                             ' format, use the p7zip package instead.)',
              'Essential': 'no',
              'Homepage': 'https://tukaani.org/xz/',
              'Installed-Size': '435',
              'Maintainer': 'Sebastian Andrzej Siewior <sebastian@breakpoint.cc>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'xz-utils',
              'Status': 'install ok installed',
              'Summary': 'XZ-format compression library',
              'Version': '5.8.1-1+deb13u2'},
 'libmagic-mgc': {'Architecture': 'amd64',
                  'Description': 'File type determination library using "magic" numbers (compiled '
                                 'magic file)\n'
                                 ' This package provides the compiled magic file "magic.mgc". It '
                                 'has\n'
                                 ' been separated from libmagic1t64 in order to meet the '
                                 'multiarch\n'
                                 ' requirements without breaking applications that expect this '
                                 'file\n'
                                 ' at its absolute path.',
                  'Essential': 'no',
                  'Homepage': 'https://www.darwinsys.com/file/',
                  'Installed-Size': '10154',
                  'Maintainer': 'Christoph Biedl <debian.axhn@manchmal.in-ulm.de>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'file',
                  'Status': 'install ok installed',
                  'Summary': 'File type determination library using "magic" numbers (compiled '
                             'magic file)',
                  'Version': '1:5.46-5'},
 'libmagic1t64': {'Architecture': 'amd64',
                  'Breaks': 'libmagic1 (<< 1:5.46-5)',
                  'Conffiles': ' /etc/magic 272913026300e7ae9b5e2d51f138e674\n'
                               ' /etc/magic.mime 272913026300e7ae9b5e2d51f138e674',
                  'Depends': 'libbz2-1.0, libc6 (>= 2.38), liblzma5 (>= 5.1.1alpha+20120614), '
                             'zlib1g (>= 1:1.1.4), libmagic-mgc (= 1:5.46-5)',
                  'Description': 'Recognize the type of data in a file using "magic" numbers - '
                                 'library\n'
                                 ' This library can be used to classify files according to magic '
                                 'number\n'
                                 ' tests. It implements the core functionality of the file '
                                 'command.',
                  'Essential': 'no',
                  'Homepage': 'https://www.darwinsys.com/file/',
                  'Installed-Size': '244',
                  'Maintainer': 'Christoph Biedl <debian.axhn@manchmal.in-ulm.de>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Provides': 'libmagic1 (= 1:5.46-5)',
                  'Replaces': 'libmagic1',
                  'Section': 'libs',
                  'Source': 'file',
                  'Status': 'install ok installed',
                  'Suggests': 'file',
                  'Summary': 'Recognize the type of data in a file using "magic" numbers - library',
                  'Version': '1:5.46-5'},
 'libmariadb3': {'Architecture': 'amd64',
                 'Breaks': 'libmariadbclient18',
                 'Conflicts': 'mariadb-galera-server-10.0, mariadb-galera-server-5.5, '
                              'mariadb-server-10.0, mariadb-server-5.1, mariadb-server-5.2, '
                              'mariadb-server-5.3, mariadb-server-5.5',
                 'Depends': 'mariadb-common, libc6 (>= 2.34), libssl3t64 (>= 3.0.0), zlib1g (>= '
                            '1:1.1.4)',
                 'Description': 'MariaDB database client library\n'
                                ' MariaDB is a fast, stable and true multi-user, multi-threaded '
                                'SQL database\n'
                                ' server. SQL (Structured Query Language) is the most popular '
                                'database query\n'
                                ' language in the world. The main goals of MariaDB are speed, '
                                'robustness and\n'
                                ' ease of use.\n'
                                ' .\n'
                                ' This package includes the client library.',
                 'Essential': 'no',
                 'Homepage': 'https://mariadb.org/',
                 'Installed-Size': '581',
                 'Maintainer': 'Debian MySQL Maintainers <pkg-mysql-maint@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Replaces': 'libmariadbclient18',
                 'Section': 'libs',
                 'Source': 'mariadb',
                 'Status': 'install ok installed',
                 'Summary': 'MariaDB database client library',
                 'Version': '1:11.8.9+ds-0+deb13u1'},
 'libmaxminddb0': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.33)',
                   'Description': 'IP geolocation database library\n'
                                  ' The libmaxminddb library provides a C library for reading '
                                  'MaxMind DB files,\n'
                                  ' including the GeoIP2 databases from MaxMind. This is a custom '
                                  'binary format\n'
                                  ' designed to facilitate fast lookups of IP addresses while '
                                  'allowing for great\n'
                                  ' flexibility in the type of data associated with an address.\n'
                                  ' .\n'
                                  ' The MaxMind DB format is an open format. The spec is available '
                                  'at\n'
                                  ' https://maxmind.github.io/MaxMind-DB/. This spec is licensed '
                                  'under the Creative\n'
                                  ' Commons Attribution-ShareAlike 3.0 Unported License.',
                   'Essential': 'no',
                   'Homepage': 'https://maxmind.github.io/libmaxminddb/',
                   'Installed-Size': '57',
                   'Maintainer': 'Faidon Liambotis <paravoid@debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'libmaxminddb',
                   'Status': 'install ok installed',
                   'Suggests': 'mmdb-bin',
                   'Summary': 'IP geolocation database library',
                   'Version': '1.12.2-1'},
 'libmd0': {'Architecture': 'amd64',
            'Depends': 'libc6 (>= 2.33)',
            'Description': 'message digest functions from BSD systems - shared library\n'
                           ' The libmd library provides various message digest ("hash") '
                           'functions,\n'
                           ' as found on various BSDs on a library with the same name and with a\n'
                           ' compatible API.',
            'Essential': 'no',
            'Homepage': 'https://www.hadrons.org/software/libmd/',
            'Installed-Size': '94',
            'Maintainer': 'Guillem Jover <guillem@debian.org>',
            'Multi-Arch': 'same',
            'Priority': 'optional',
            'Protected': 'no',
            'Section': 'libs',
            'Source': 'libmd (1.1.0-2)',
            'Status': 'install ok installed',
            'Summary': 'message digest functions from BSD systems - shared library',
            'Version': '1.1.0-2+b1'},
 'libmnl0': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.14)',
             'Description': 'minimalistic Netlink communication library\n'
                            ' libmnl is a minimalistic user-space library oriented to Netlink '
                            'developers.\n'
                            ' There are a lot of common tasks in parsing, validating, constructing '
                            'of\n'
                            ' both the Netlink header and TLVs that are repetitive and easy to get '
                            'wrong.\n'
                            ' This library aims to provide simple helpers that allows you to '
                            're-use code\n'
                            ' and to avoid re-inventing the wheel.\n'
                            ' .\n'
                            ' The main features of this library are:\n'
                            ' .\n'
                            ' Small: the shared library requires around 30KB for an x86-based '
                            'computer.\n'
                            ' .\n'
                            ' Simple: this library avoids complexity and elaborated abstractions '
                            'that\n'
                            ' tend to hide Netlink details.\n'
                            ' .\n'
                            ' Easy to use: the library simplifies the work for Netlink-wise '
                            'developers.\n'
                            ' It provides functions to make socket handling, message building,\n'
                            ' validating, parsing and sequence tracking, easier.\n'
                            ' .\n'
                            ' Easy to re-use: you can use the library to build your own '
                            'abstraction\n'
                            ' layer on top of this library.\n'
                            ' .\n'
                            ' Decoupling: the interdependency of the main bricks that compose the\n'
                            ' library is reduced, i.e. the library provides many helpers, but the\n'
                            ' programmer is not forced to use them.\n'
                            ' .\n'
                            ' This package contains the shared libraries needed to run programs '
                            'that use\n'
                            ' the minimalistic Netlink communication library.',
             'Essential': 'no',
             'Homepage': 'https://netfilter.org/projects/libmnl/',
             'Installed-Size': '45',
             'Maintainer': 'Debian Netfilter Packaging Team '
                           '<pkg-netfilter-team@lists.alioth.debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'libmnl',
             'Status': 'install ok installed',
             'Summary': 'minimalistic Netlink communication library',
             'Version': '1.0.5-3'},
 'libmount1': {'Architecture': 'amd64',
               'Depends': 'libblkid1 (= 2.41.5-0+deb13u1), libc6 (>= 2.38), libselinux1 (>= 3.1~)',
               'Description': 'device mounting library\n'
                              ' This device mounting library is used by mount and umount helpers.',
               'Essential': 'no',
               'Homepage': 'https://github.com/util-linux/util-linux',
               'Installed-Size': '565',
               'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'util-linux',
               'Status': 'install ok installed',
               'Suggests': 'cryptsetup-bin',
               'Summary': 'device mounting library',
               'Version': '2.41.5-0+deb13u1'},
 'libmpfr6': {'Architecture': 'amd64',
              'Breaks': 'libcgal13 (<< 4.11-2+b1), libflint-2.5.2 (<< 2.5.2-17+b2), libgiac0 (<< '
                        '1.2.3.57+dfsg1-2+b4), libgmp3 (<< 4.1.4-3), libmpc3 (<< 1.1.0-1~), '
                        'libnormaliz3 (<< 3.5.1+ds-4), sagemath (<< 8.1-2+b2)',
              'Depends': 'libc6 (>= 2.14), libgmp10 (>= 2:6.3.0+dfsg)',
              'Description': 'multiple precision floating-point computation\n'
                             ' MPFR provides a library for multiple-precision floating-point '
                             'computation\n'
                             ' with correct rounding.  The computation is both efficient and has '
                             'a\n'
                             ' well-defined semantics. It copies the good ideas from the\n'
                             ' ANSI/IEEE-754 standard for double-precision floating-point '
                             'arithmetic\n'
                             ' (53-bit mantissa).',
              'Essential': 'no',
              'Homepage': 'https://www.mpfr.org/',
              'Installed-Size': '1225',
              'Maintainer': 'Debian GCC Maintainers <debian-gcc@lists.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'mpfr4',
              'Status': 'install ok installed',
              'Summary': 'multiple precision floating-point computation',
              'Version': '4.2.2-1'},
 'libncurses6': {'Architecture': 'amd64',
                 'Breaks': 'cowdancer (<< 0.89~)',
                 'Depends': 'libtinfo6 (= 6.5+20250216-2), libc6 (>= 2.34)',
                 'Description': 'shared libraries for terminal handling\n'
                                ' The ncurses library routines are a terminal-independent method '
                                'of\n'
                                ' updating character screens with reasonable optimization.\n'
                                ' .\n'
                                ' This package contains the shared libraries necessary to run '
                                'programs\n'
                                ' compiled with ncurses.',
                 'Essential': 'no',
                 'Homepage': 'https://invisible-island.net/ncurses/',
                 'Installed-Size': '342',
                 'Maintainer': 'Ncurses Maintainers <ncurses@packages.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'libgpm2',
                 'Section': 'libs',
                 'Source': 'ncurses',
                 'Status': 'install ok installed',
                 'Summary': 'shared libraries for terminal handling',
                 'Version': '6.5+20250216-2'},
 'libncursesw6': {'Architecture': 'amd64',
                  'Depends': 'libtinfo6 (= 6.5+20250216-2), libc6 (>= 2.34)',
                  'Description': 'shared libraries for terminal handling (wide character support)\n'
                                 ' The ncurses library routines are a terminal-independent method '
                                 'of\n'
                                 ' updating character screens with reasonable optimization.\n'
                                 ' .\n'
                                 ' This package contains the shared libraries necessary to run '
                                 'programs\n'
                                 ' compiled with ncursesw, which includes support for wide '
                                 'characters.',
                  'Essential': 'no',
                  'Homepage': 'https://invisible-island.net/ncurses/',
                  'Installed-Size': '419',
                  'Maintainer': 'Ncurses Maintainers <ncurses@packages.debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Recommends': 'libgpm2',
                  'Section': 'libs',
                  'Source': 'ncurses',
                  'Status': 'install ok installed',
                  'Summary': 'shared libraries for terminal handling (wide character support)',
                  'Version': '6.5+20250216-2'},
 'libnetfilter-conntrack3': {'Architecture': 'amd64',
                             'Depends': 'libc6 (>= 2.14), libmnl0 (>= 1.0.3-4~), libnfnetlink0 (>= '
                                        '1.0.2)',
                             'Description': 'Netfilter netlink-conntrack library\n'
                                            ' libnetfilter_conntrack is a userspace library '
                                            'providing a programming\n'
                                            ' interface (API) to the in-kernel connection tracking '
                                            'state table.',
                             'Essential': 'no',
                             'Homepage': 'https://www.netfilter.org/projects/libnetfilter_conntrack/',
                             'Installed-Size': '144',
                             'Maintainer': 'Debian Netfilter Packaging Team '
                                           '<team+pkg-netfilter-team@tracker.debian.org>',
                             'Multi-Arch': 'same',
                             'Priority': 'optional',
                             'Protected': 'no',
                             'Section': 'libs',
                             'Source': 'libnetfilter-conntrack',
                             'Status': 'install ok installed',
                             'Summary': 'Netfilter netlink-conntrack library',
                             'Version': '1.1.0-1'},
 'libnetplan1': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libglib2.0-0t64 (>= 2.76.0), libuuid1 (>= 2.16), '
                            'libyaml-0-2',
                 'Description': 'Declarative network configuration runtime library\n'
                                ' Netplan reads YAML network configuration files which are '
                                'written\n'
                                ' by administrators, installers, cloud image instantiations, or '
                                'other OS\n'
                                ' deployments. During early boot it then generates backend '
                                'specific\n'
                                ' configuration files in /run to hand off control of devices to a '
                                'particular\n'
                                ' networking daemon.\n'
                                ' .\n'
                                ' Currently supported backends are networkd and NetworkManager.\n'
                                ' .\n'
                                ' This package contains the necessary runtime library files.',
                 'Essential': 'no',
                 'Homepage': 'https://netplan.io/',
                 'Installed-Size': '381',
                 'Maintainer': 'Debian Networking Team <team+networking@tracker.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'netplan.io',
                 'Status': 'install ok installed',
                 'Summary': 'Declarative network configuration runtime library',
                 'Version': '1.1.2-7'},
 'libnettle8t64': {'Architecture': 'amd64',
                   'Breaks': 'libnettle8 (<< 3.10.1-1)',
                   'Depends': 'libc6 (>= 2.17)',
                   'Description': 'low level cryptographic library (symmetric and one-way '
                                  'cryptos)\n'
                                  ' Nettle is a cryptographic library that is designed to fit '
                                  'easily in more or\n'
                                  ' less any context: In crypto toolkits for object-oriented '
                                  'languages (C++,\n'
                                  ' Python, Pike, ...), in applications like LSH or GNUPG, or even '
                                  'in kernel\n'
                                  ' space.\n'
                                  ' .\n'
                                  ' It tries to solve a problem of providing a common set of '
                                  'cryptographic\n'
                                  ' algorithms for higher-level applications by implementing a\n'
                                  ' context-independent set of cryptographic algorithms. In that '
                                  'light, Nettle\n'
                                  " doesn't do any memory allocation or I/O, it simply provides "
                                  'the\n'
                                  ' cryptographic algorithms for the application to use in any '
                                  'environment and\n'
                                  ' in any way it needs.\n'
                                  ' .\n'
                                  ' This package contains the symmetric and one-way cryptographic\n'
                                  ' algorithms. To avoid having this package depend on libgmp, '
                                  'the\n'
                                  ' asymmetric cryptos reside in a separate library, libhogweed.',
                   'Essential': 'no',
                   'Homepage': 'https://www.lysator.liu.se/~nisse/nettle/',
                   'Installed-Size': '560',
                   'Maintainer': 'Magnus Holmgren <holmgren@debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Provides': 'libnettle8 (= 3.10.1-1)',
                   'Replaces': 'libnettle8',
                   'Section': 'libs',
                   'Source': 'nettle',
                   'Status': 'install ok installed',
                   'Summary': 'low level cryptographic library (symmetric and one-way cryptos)',
                   'Version': '3.10.1-1'},
 'libnewt0.52': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libslang2 (>= 2.2.4)',
                 'Description': "Not Erik's Windowing Toolkit - text mode windowing with slang\n"
                                ' Newt is a windowing toolkit for text mode built from the slang '
                                'library.\n'
                                ' It allows color text mode applications to easily use stackable '
                                'windows,\n'
                                ' push buttons, check boxes, radio buttons, lists, entry fields, '
                                'labels,\n'
                                ' and displayable text. Scrollbars are supported, and forms may be '
                                'nested\n'
                                ' to provide extra functionality. This package contains the shared '
                                'library\n'
                                ' for programs that have been built with newt.',
                 'Essential': 'no',
                 'Homepage': 'https://pagure.io/newt',
                 'Installed-Size': '365',
                 'Maintainer': 'Alastair McKinstry <mckinstry@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'libfribidi0',
                 'Section': 'libs',
                 'Source': 'newt',
                 'Status': 'install ok installed',
                 'Summary': "Not Erik's Windowing Toolkit - text mode windowing with slang",
                 'Version': '0.52.25-1'},
 'libnfnetlink0': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.14)',
                   'Description': 'Netfilter netlink library\n'
                                  ' libnfnetlink is the low-level library for netfilter related\n'
                                  ' kernel/userspace communication. It provides a generic '
                                  'messaging\n'
                                  ' infrastructure for in-kernel netfilter subsystems (such as\n'
                                  ' nfnetlink_log, nfnetlink_queue, nfnetlink_conntrack) and '
                                  'their\n'
                                  ' respective users and/or management tools in userspace.',
                   'Essential': 'no',
                   'Homepage': 'https://git.netfilter.org/libnfnetlink',
                   'Installed-Size': '51',
                   'Maintainer': 'Debian Netfilter Packaging Team '
                                 '<team+pkg-netfilter-team@tracker.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'libnfnetlink',
                   'Status': 'install ok installed',
                   'Summary': 'Netfilter netlink library',
                   'Version': '1.0.2-3'},
 'libnftnl11': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.34), libmnl0 (>= 1.0.3-4~)',
                'Description': 'Netfilter nftables userspace API library\n'
                               ' libnftnl is the low-level library for Netfilter 4th generation\n'
                               ' framework nftables.\n'
                               ' .\n'
                               ' Is the user-space library for low-level interaction with\n'
                               " nftables Netlink's API over libmnl.",
                'Essential': 'no',
                'Homepage': 'https://git.netfilter.org/libnftnl',
                'Installed-Size': '244',
                'Maintainer': 'Debian Netfilter Packaging Team '
                              '<team+pkg-netfilter-team@tracker.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'libnftnl',
                'Status': 'install ok installed',
                'Summary': 'Netfilter nftables userspace API library',
                'Version': '1.2.9-1'},
 'libnghttp2-14': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.17)',
                   'Description': 'library implementing HTTP/2 protocol (shared library)\n'
                                  ' This is an implementation of the Hypertext Transfer Protocol '
                                  'version\n'
                                  ' 2 in C. The framing layer of HTTP/2 is implemented as a '
                                  'reusable C\n'
                                  ' library.\n'
                                  ' .\n'
                                  ' This package installs a shared library.',
                   'Essential': 'no',
                   'Homepage': 'https://nghttp2.org/',
                   'Installed-Size': '229',
                   'Maintainer': 'Tomasz Buchert <tomasz@debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'nghttp2',
                   'Status': 'install ok installed',
                   'Summary': 'library implementing HTTP/2 protocol (shared library)',
                   'Version': '1.64.0-1.1+deb13u2'},
 'libnghttp3-9': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.14)',
                  'Description': 'HTTP/3 library with QUIC and QPACK (library)\n'
                                 ' nghttp3 implements HTTP/3 functions in C. For now it supports '
                                 'several\n'
                                 ' HTTP actions like request, response and server push.\n'
                                 ' .\n'
                                 ' This package contains the shared library.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/ngtcp2/nghttp3',
                  'Installed-Size': '201',
                  'Maintainer': 'Debian Curl Maintainers <team+curl@tracker.debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'nghttp3',
                  'Status': 'install ok installed',
                  'Summary': 'HTTP/3 library with QUIC and QPACK (library)',
                  'Version': '1.8.0-1'},
 'libnss-myhostname': {'Architecture': 'amd64',
                       'Depends': 'libc6 (>= 2.38), libcap2 (>= 1:2.10)',
                       'Description': 'nss module providing fallback resolution for the current '
                                      'hostname\n'
                                      ' This package contains a plugin for the Name Service '
                                      'Switch, providing host\n'
                                      ' name resolution for the locally configured system hostname '
                                      'as returned by\n'
                                      ' gethostname(2). It returns all locally configured public '
                                      'IP addresses or -- if\n'
                                      ' none are configured, the IPv4 address 127.0.0.2 (which is '
                                      'on the local\n'
                                      ' loopback) and the IPv6 address ::1 (which is the local '
                                      'host).\n'
                                      ' .\n'
                                      ' A lot of software relies on that the local host name is '
                                      'resolvable. This\n'
                                      ' package provides an alternative to the fragile and '
                                      'error-prone manual editing\n'
                                      ' of /etc/hosts.\n'
                                      ' .\n'
                                      ' Installing this package automatically adds myhostname to '
                                      '/etc/nsswitch.conf.',
                       'Essential': 'no',
                       'Homepage': 'https://systemd.io',
                       'Installed-Size': '258',
                       'Maintainer': 'Debian systemd Maintainers '
                                     '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                       'Multi-Arch': 'same',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'admin',
                       'Source': 'systemd',
                       'Status': 'install ok installed',
                       'Summary': 'nss module providing fallback resolution for the current '
                                  'hostname',
                       'Version': '257.13-1~deb13u1'},
 'libnss-resolve': {'Architecture': 'amd64',
                    'Depends': 'libc6 (>= 2.39), libcap2 (>= 1:2.10), systemd-resolved (= '
                               '257.13-1~deb13u1)',
                    'Description': 'nss module to resolve names via systemd-resolved\n'
                                   ' nss-resolve is a plugin for the GNU Name Service Switch (NSS) '
                                   'functionality\n'
                                   ' of the GNU C Library (glibc) providing DNS and LLMNR '
                                   'resolution to programs via\n'
                                   ' the systemd-resolved daemon (provided in the systemd-resolved '
                                   'package).\n'
                                   ' .\n'
                                   ' Installing this package automatically adds resolve to '
                                   '/etc/nsswitch.conf.',
                    'Essential': 'no',
                    'Homepage': 'https://systemd.io',
                    'Installed-Size': '282',
                    'Maintainer': 'Debian systemd Maintainers '
                                  '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Section': 'admin',
                    'Source': 'systemd',
                    'Status': 'install ok installed',
                    'Summary': 'nss module to resolve names via systemd-resolved',
                    'Version': '257.13-1~deb13u1'},
 'libnuma1': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38)',
              'Description': 'Libraries for controlling NUMA policy\n'
                             ' Library to control specific NUMA (Non-Uniform Memory Architecture)\n'
                             ' scheduling or memory placement policies.',
              'Essential': 'no',
              'Homepage': 'https://github.com/numactl/numactl',
              'Installed-Size': '75',
              'Maintainer': 'Ian Wienand <ianw@debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'numactl',
              'Status': 'install ok installed',
              'Summary': 'Libraries for controlling NUMA policy',
              'Version': '2.0.19-1'},
 'libp11-kit0': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libffi8 (>= 3.4)',
                 'Description': 'library for loading and coordinating access to PKCS#11 modules - '
                                'runtime\n'
                                ' The p11-kit library provides a way to load and enumerate '
                                'Public-Key\n'
                                ' Cryptography Standard #11 modules, along with a standard '
                                'configuration\n'
                                " setup for installing PKCS#11 modules so that they're "
                                'discoverable. It\n'
                                ' also solves problems with coordinating the use of PKCS#11 by '
                                'different\n'
                                ' components or libraries living in the same process.\n'
                                ' .\n'
                                ' This package contains the shared library required for '
                                'applications loading\n'
                                ' and accessing PKCS#11 modules.',
                 'Essential': 'no',
                 'Homepage': 'https://p11-glue.github.io/p11-glue/p11-kit.html',
                 'Installed-Size': '1882',
                 'Maintainer': 'Debian GnuTLS Maintainers '
                               '<pkg-gnutls-maint@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'p11-kit',
                 'Status': 'install ok installed',
                 'Summary': 'library for loading and coordinating access to PKCS#11 modules - '
                            'runtime',
                 'Version': '0.25.5-3'},
 'libpam-modules': {'Architecture': 'amd64',
                    'Conffiles': ' /etc/security/access.conf 55930ab185d7c100b58da36cd44f1dc5\n'
                                 ' /etc/security/faillock.conf 164da8ffb87f3074179bc60b71d0b99f\n'
                                 ' /etc/security/group.conf f1e26e8db6f7abd2d697d7dad3422c36\n'
                                 ' /etc/security/limits.conf 0b1967ff9042a716ce6b01cb999aa1f5\n'
                                 ' /etc/security/namespace.conf 6b3796403421d66db7defc46517711bc\n'
                                 ' /etc/security/namespace.init 260eb0c3368ffaaf861e003e27618476\n'
                                 ' /etc/security/pam_env.conf 89cc8702173d5cd51abc152ae9f8d6bc\n'
                                 ' /etc/security/pwhistory.conf 46472157dab7894436c6ba3ccdfcaca6\n'
                                 ' /etc/security/sepermit.conf 3d82df292d497bbeaaf8ebef18cd14f1\n'
                                 ' /etc/security/time.conf 06e05c6079e839c8833ac7c3abfde192',
                    'Conflicts': 'libpam-mkhomedir, libpam-motd, libpam-umask',
                    'Description': 'Pluggable Authentication Modules for PAM\n'
                                   ' This package completes the set of modules for PAM. It '
                                   'includes the\n'
                                   '  pam_unix.so module as well as some specialty modules.',
                    'Essential': 'no',
                    'Homepage': 'http://www.linux-pam.org/',
                    'Installed-Size': '923',
                    'Maintainer': 'Sam Hartman <hartmans@debian.org>',
                    'Multi-Arch': 'same',
                    'Pre-Depends': 'libaudit1 (>= 1:2.2.1), libc6 (>= 2.38), libcrypt1 (>= '
                                   '1:4.3.0), libdb5.3t64, libpam0g (>= 1.4.1), libselinux1 (>= '
                                   '3.1~), libsystemd0 (>= 254), debconf (>= 0.5) | debconf-2.0, '
                                   'libpam-modules-bin (= 1.7.0-5)',
                    'Priority': 'required',
                    'Protected': 'no',
                    'Provides': 'libpam-mkhomedir, libpam-motd, libpam-umask',
                    'Replaces': 'libpam-umask, libpam0g-util',
                    'Section': 'admin',
                    'Source': 'pam',
                    'Status': 'install ok installed',
                    'Summary': 'Pluggable Authentication Modules for PAM',
                    'Version': '1.7.0-5'},
 'libpam-modules-bin': {'Architecture': 'amd64',
                        'Depends': 'libaudit1 (>= 1:2.2.1), libc6 (>= 2.38), libcrypt1 (>= '
                                   '1:4.3.0), libpam0g (>= 0.99.7.1), libselinux1 (>= 3.1~), '
                                   'libsystemd0 (>= 254)',
                        'Description': 'Pluggable Authentication Modules for PAM - helper '
                                       'binaries\n'
                                       ' This package contains helper binaries used by the '
                                       'standard set of PAM\n'
                                       ' modules in the libpam-modules package.',
                        'Essential': 'no',
                        'Homepage': 'http://www.linux-pam.org/',
                        'Installed-Size': '206',
                        'Maintainer': 'Sam Hartman <hartmans@debian.org>',
                        'Multi-Arch': 'foreign',
                        'Priority': 'required',
                        'Protected': 'no',
                        'Replaces': 'libpam-modules (<< 1.5.2-5~)',
                        'Section': 'admin',
                        'Source': 'pam',
                        'Status': 'install ok installed',
                        'Summary': 'Pluggable Authentication Modules for PAM - helper binaries',
                        'Version': '1.7.0-5'},
 'libpam-runtime': {'Architecture': 'all',
                    'Breaks': 'libpam-modules (<< 1.7.0), libpam-modules-bin (<< 1.7.0)',
                    'Conffiles': ' /etc/pam.conf 87fc76f18e98ee7d3848f6b81b3391e5\n'
                                 ' /etc/pam.d/other 31aa7f2181889ffb00b87df4126d1701',
                    'Depends': 'debconf (>= 0.5) | debconf-2.0, debconf (>= 1.5.19) | cdebconf, '
                               'libpam-modules (>= 1.0.1-6)',
                    'Description': 'Runtime support for the PAM library\n'
                                   ' Contains configuration files and  directories required for\n'
                                   ' authentication  to work on Debian systems.  This package is '
                                   'required\n'
                                   ' on almost all installations.',
                    'Essential': 'no',
                    'Homepage': 'http://www.linux-pam.org/',
                    'Installed-Size': '1028',
                    'Maintainer': 'Sam Hartman <hartmans@debian.org>',
                    'Multi-Arch': 'foreign',
                    'Priority': 'required',
                    'Protected': 'no',
                    'Replaces': 'libpam-modules (<< 1.7.0), libpam-modules-bin (<< 1.7.0)',
                    'Section': 'admin',
                    'Source': 'pam',
                    'Status': 'install ok installed',
                    'Summary': 'Runtime support for the PAM library',
                    'Version': '1.7.0-5'},
 'libpam-systemd': {'Architecture': 'amd64',
                    'Conflicts': 'libpam-elogind-compat',
                    'Depends': 'libc6 (>= 2.39), libcap2 (>= 1:2.10), libpam0g (>= 0.99.7.1), '
                               'systemd (= 257.13-1~deb13u1), libpam-runtime, '
                               'default-dbus-system-bus | dbus-system-bus, systemd-sysv',
                    'Description': 'system and service manager - PAM module\n'
                                   ' This package contains the PAM module which registers user '
                                   'sessions in\n'
                                   ' the systemd control group hierarchy for logind.\n'
                                   ' .\n'
                                   ' If in doubt, do install this package.\n'
                                   ' .\n'
                                   ' Packages that depend on logind functionality need to depend '
                                   'on libpam-systemd.',
                    'Essential': 'no',
                    'Homepage': 'https://systemd.io',
                    'Installed-Size': '700',
                    'Maintainer': 'Debian systemd Maintainers '
                                  '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'standard',
                    'Protected': 'no',
                    'Provides': 'default-logind (= 257.13-1~deb13u1), logind (= 257.13-1~deb13u1)',
                    'Recommends': 'dbus-user-session',
                    'Section': 'admin',
                    'Source': 'systemd',
                    'Status': 'install ok installed',
                    'Suggests': 'libcryptsetup12, libidn2-0, libp11-kit0, libtss2-rc0t64',
                    'Summary': 'system and service manager - PAM module',
                    'Version': '257.13-1~deb13u1'},
 'libpam0g': {'Architecture': 'amd64',
              'Breaks': 'libpam0t64 (<< 1.5.3-5)',
              'Depends': 'libaudit1 (>= 1:2.2.1), libc6 (>= 2.34), debconf (>= 0.5) | debconf-2.0',
              'Description': 'Pluggable Authentication Modules library\n'
                             ' Contains the shared library for Linux-PAM, a library that enables '
                             'the\n'
                             ' local system administrator to choose how applications authenticate '
                             'users.\n'
                             ' In other words, without rewriting or recompiling a PAM-aware '
                             'application,\n'
                             ' it is possible to switch between the authentication mechanism(s) it '
                             'uses.\n'
                             ' One may entirely upgrade the local authentication system without '
                             'touching\n'
                             ' the applications themselves.',
              'Essential': 'no',
              'Homepage': 'http://www.linux-pam.org/',
              'Installed-Size': '194',
              'Maintainer': 'Sam Hartman <hartmans@debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Replaces': 'libpam0g-util, libpam0t64 (<< 1.5.3-5)',
              'Section': 'libs',
              'Source': 'pam',
              'Status': 'install ok installed',
              'Suggests': 'libpam-doc',
              'Summary': 'Pluggable Authentication Modules library',
              'Version': '1.7.0-5'},
 'libpcap0.8t64': {'Architecture': 'amd64',
                   'Breaks': 'libpcap0.8 (<< 1.10.5-2)',
                   'Depends': 'libc6 (>= 2.38), libdbus-1-3 (>= 1.10)',
                   'Description': 'system interface for user-level packet capture\n'
                                  ' libpcap (Packet CAPture) provides a portable framework for '
                                  'low-level\n'
                                  ' network monitoring.  Applications include network statistics '
                                  'collection,\n'
                                  ' security monitoring, network debugging, etc.\n'
                                  ' .\n'
                                  ' Since almost every system vendor provides a different '
                                  'interface for\n'
                                  ' packet capture, and since there are several tools that require '
                                  'this\n'
                                  ' functionality, the libpcap authors created this '
                                  'system-independent API\n'
                                  ' to ease in porting and to alleviate the need for several\n'
                                  ' system-dependent packet capture modules in each application.',
                   'Essential': 'no',
                   'Homepage': 'https://www.tcpdump.org/',
                   'Installed-Size': '390',
                   'Maintainer': 'Debian Security Tools <team+pkg-security@tracker.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Provides': 'libpcap0.8 (= 1.10.5-2)',
                   'Replaces': 'libpcap0.8, libpcap0.8-dev (<< 1.10.4-3)',
                   'Section': 'libs',
                   'Source': 'libpcap',
                   'Status': 'install ok installed',
                   'Summary': 'system interface for user-level packet capture',
                   'Version': '1.10.5-2'},
 'libpci3': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.38), libudev1 (>= 196), zlib1g (>= 1:1.1.4), pci.ids (>= '
                        '0.0~2019.11.10-2)',
             'Description': 'PCI utilities (shared library)\n'
                            ' This package contains the libpci shared library files.\n'
                            ' .\n'
                            ' The libpci library provides portable access to configuration\n'
                            ' registers of devices connected to the PCI bus.',
             'Essential': 'no',
             'Homepage': 'https://mj.ucw.cz/sw/pciutils/',
             'Installed-Size': '143',
             'Maintainer': 'Guillem Jover <guillem@debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Source': 'pciutils',
             'Status': 'install ok installed',
             'Summary': 'PCI utilities (shared library)',
             'Version': '1:3.13.0-2'},
 'libpcre2-8-0': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.34)',
                  'Description': 'New Perl Compatible Regular Expression Library- 8 bit runtime '
                                 'files\n'
                                 ' This is PCRE2, the new implementation of PCRE, a library of '
                                 'functions\n'
                                 ' to support regular expressions whose syntax and semantics are '
                                 'as\n'
                                 ' close as possible to those of the Perl 5 language. New '
                                 'projects\n'
                                 ' should use this library in preference to the older library,\n'
                                 ' confusingly called pcre3 in Debian.\n'
                                 ' .\n'
                                 ' This package contains the 8 bit runtime library, which operates '
                                 'on\n'
                                 ' ASCII and UTF-8 input.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/PCRE2Project/pcre2',
                  'Installed-Size': '774',
                  'Maintainer': 'Matthew Vernon <matthew@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'pcre2',
                  'Status': 'install ok installed',
                  'Summary': 'New Perl Compatible Regular Expression Library- 8 bit runtime files',
                  'Version': '10.46-1~deb13u3'},
 'libpcre2-posix3': {'Architecture': 'amd64',
                     'Conflicts': 'libpcre2-posix0',
                     'Depends': 'libc6 (>= 2.4), libpcre2-8-0 (>= 10.22)',
                     'Description': 'New Perl Compatible Regular Expression Library - '
                                    'posix-compatible runtime files\n'
                                    ' This is PCRE2, the new implementation of PCRE, a library of '
                                    'functions\n'
                                    ' to support regular expressions whose syntax and semantics '
                                    'are as\n'
                                    ' close as possible to those of the Perl 5 language. New '
                                    'projects\n'
                                    ' should use this library in preference to the older library,\n'
                                    ' confusingly called pcre3 in Debian.\n'
                                    ' .\n'
                                    ' This package contains the runtime library for the '
                                    'posix-compatible API.',
                     'Essential': 'no',
                     'Homepage': 'https://github.com/PCRE2Project/pcre2',
                     'Installed-Size': '90',
                     'Maintainer': 'Matthew Vernon <matthew@debian.org>',
                     'Multi-Arch': 'same',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Replaces': 'libpcre2-posix0',
                     'Section': 'libs',
                     'Source': 'pcre2',
                     'Status': 'install ok installed',
                     'Summary': 'New Perl Compatible Regular Expression Library - posix-compatible '
                                'runtime files',
                     'Version': '10.46-1~deb13u3'},
 'libperl5.40': {'Architecture': 'amd64',
                 'Breaks': 'libcompress-raw-bzip2-perl (<< 2.212), libcompress-raw-zlib-perl (<< '
                           '2.212), libcompress-zlib-perl (<< 2.212), libdigest-md5-perl (<< '
                           '2.58.01), libdigest-sha-perl (<< 6.04), libencode-perl (<< 3.21), '
                           'libfilter-perl (<< 1.64), libio-compress-base-perl (<< 2.212), '
                           'libio-compress-bzip2-perl (<< 2.212), libio-compress-perl (<< 2.212), '
                           'libio-compress-zlib-perl (<< 2.212), libmime-base64-perl (<< 3.16.01), '
                           'libstorable-perl (<< 3.32), libsys-syslog-perl (<< 0.36), '
                           'libthreads-perl (<< 2.40), libthreads-shared-perl (<< 1.69), '
                           'libtime-hires-perl (<< 1.9777), libtime-piece-perl (<< 1.3401.01)',
                 'Depends': 'libbz2-1.0, libc6 (>= 2.38), libcrypt1 (>= 1:4.1.0), libdb5.3t64, '
                            'libgdbm-compat4t64 (>= 1.18-3), libgdbm6t64 (>= 1.21), zlib1g (>= '
                            '1:1.2.3.4), perl-modules-5.40 (>= 5.40.1-6+deb13u1)',
                 'Description': 'shared Perl library\n'
                                ' This package contains the shared Perl library, used by '
                                'applications\n'
                                ' which embed a Perl interpreter.\n'
                                ' .\n'
                                ' It also contains the architecture-dependent parts of the '
                                'standard\n'
                                ' library (and depends on perl-modules-5.40 which contains the\n'
                                ' architecture-independent parts).',
                 'Essential': 'no',
                 'Homepage': 'https://dev.perl.org/perl5/',
                 'Installed-Size': '29322',
                 'Maintainer': 'Niko Tyni <ntyni@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Replaces': 'libarchive-tar-perl (<= 1.38-2), libcompress-raw-bzip2-perl (<< '
                             '2.212), libcompress-raw-zlib-perl (<< 2.212), libcompress-zlib-perl '
                             '(<< 2.212), libdigest-md5-perl (<< 2.58.01), libdigest-sha-perl (<< '
                             '6.04), libencode-perl (<< 3.21), libio-compress-base-perl (<< '
                             '2.212), libio-compress-bzip2-perl (<< 2.212), libio-compress-perl '
                             '(<< 2.212), libio-compress-zlib-perl (<< 2.212), libmime-base64-perl '
                             '(<< 3.16.01), libmodule-corelist-perl (<< 2.14-2), libstorable-perl '
                             '(<< 3.32), libsys-syslog-perl (<< 0.36), libthreads-perl (<< 2.40), '
                             'libthreads-shared-perl (<< 1.69), libtime-hires-perl (<< 1.9777), '
                             'libtime-piece-perl (<< 1.3401.01), perl (<< 5.22.0~), perl-base (<< '
                             '5.22.0~)',
                 'Section': 'libs',
                 'Source': 'perl',
                 'Status': 'install ok installed',
                 'Suggests': 'sensible-utils',
                 'Summary': 'shared Perl library',
                 'Version': '5.40.1-6+deb13u1'},
 'libpipeline1': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.34)',
                  'Description': 'Unix process pipeline manipulation library\n'
                                 ' This is a C library for setting up and running pipelines of '
                                 'processes,\n'
                                 ' without needing to involve shell command-line parsing which is '
                                 'often\n'
                                 ' error-prone and insecure.',
                  'Essential': 'no',
                  'Homepage': 'https://libpipeline.gitlab.io/libpipeline/',
                  'Installed-Size': '101',
                  'Maintainer': 'Colin Watson <cjwatson@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'libpipeline',
                  'Status': 'install ok installed',
                  'Summary': 'Unix process pipeline manipulation library',
                  'Version': '1.5.8-1'},
 'libpng16-16t64': {'Architecture': 'amd64',
                    'Breaks': 'libpng16-16 (<< 1.6.48-1+deb13u6)',
                    'Depends': 'libc6 (>= 2.29), zlib1g (>= 1:1.2.3.4)',
                    'Description': 'PNG library - runtime (version 1.6)\n'
                                   ' libpng is a library implementing an interface for reading and '
                                   'writing\n'
                                   ' PNG (Portable Network Graphics) format files.\n'
                                   ' .\n'
                                   ' This package contains the runtime library files needed to run '
                                   'software\n'
                                   ' using libpng.',
                    'Essential': 'no',
                    'Homepage': 'http://libpng.org/pub/png/libpng.html',
                    'Installed-Size': '444',
                    'Maintainer': 'Maintainers of libpng1.6 packages '
                                  '<libpng1.6@packages.debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'libpng16-16 (= 1.6.48-1+deb13u6)',
                    'Replaces': 'libpng16-16',
                    'Section': 'libs',
                    'Source': 'libpng1.6',
                    'Status': 'install ok installed',
                    'Summary': 'PNG library - runtime (version 1.6)',
                    'Version': '1.6.48-1+deb13u6'},
 'libpolkit-agent-1-0': {'Architecture': 'amd64',
                         'Depends': 'libc6 (>= 2.38), libglib2.0-0t64 (>= 2.80.0), '
                                    'libpolkit-gobject-1-0 (= 126-2)',
                         'Description': 'polkit Authentication Agent API\n'
                                        ' polkit is a toolkit for defining and handling the policy '
                                        'that\n'
                                        ' allows unprivileged processes to speak to privileged '
                                        'processes.\n'
                                        ' It was previously named PolicyKit.\n'
                                        ' .\n'
                                        ' This package contains a library for accessing the '
                                        'authentication agent.',
                         'Essential': 'no',
                         'Homepage': 'https://github.com/polkit-org/polkit/',
                         'Installed-Size': '71',
                         'Maintainer': 'Utopia Maintenance Team '
                                       '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                         'Multi-Arch': 'same',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Section': 'libs',
                         'Source': 'policykit-1',
                         'Status': 'install ok installed',
                         'Summary': 'polkit Authentication Agent API',
                         'Version': '126-2'},
 'libpolkit-gobject-1-0': {'Architecture': 'amd64',
                           'Depends': 'libc6 (>= 2.38), libglib2.0-0t64 (>= 2.80.0), libsystemd0 '
                                      '(>= 213)',
                           'Description': 'polkit Authorization API\n'
                                          ' polkit is a toolkit for defining and handling the '
                                          'policy that\n'
                                          ' allows unprivileged processes to speak to privileged '
                                          'processes.\n'
                                          ' It was previously named PolicyKit.\n'
                                          ' .\n'
                                          ' This package contains a library for accessing polkit.',
                           'Essential': 'no',
                           'Homepage': 'https://github.com/polkit-org/polkit/',
                           'Installed-Size': '158',
                           'Maintainer': 'Utopia Maintenance Team '
                                         '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                           'Multi-Arch': 'same',
                           'Priority': 'optional',
                           'Protected': 'no',
                           'Section': 'libs',
                           'Source': 'policykit-1',
                           'Status': 'install ok installed',
                           'Summary': 'polkit Authorization API',
                           'Version': '126-2'},
 'libpopt0': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38)',
              'Description': 'lib for parsing cmdline parameters\n'
                             ' Popt was heavily influenced by the getopt() and getopt_long() '
                             'functions,\n'
                             ' but it allows more powerful argument expansion. It can parse '
                             'arbitrary\n'
                             ' argv[] style arrays and automatically set variables based on '
                             'command\n'
                             ' line arguments. It also allows command line arguments to be aliased '
                             'via\n'
                             ' configuration files and includes utility functions for parsing '
                             'arbitrary\n'
                             ' strings into argv[] arrays using shell-like rules.\n'
                             ' .\n'
                             ' This package contains the runtime library and locale data.',
              'Essential': 'no',
              'Homepage': 'https://github.com/rpm-software-management/popt',
              'Installed-Size': '245',
              'Maintainer': 'Håvard F. Aasen <havard.f.aasen@pfft.no>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'popt',
              'Status': 'install ok installed',
              'Summary': 'lib for parsing cmdline parameters',
              'Version': '1.19+dfsg-2'},
 'libproc2-0': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38), libsystemd0',
                'Description': 'library for accessing process information from /proc\n'
                               ' The libproc2 library is a way of accessing information out of the '
                               '/proc\n'
                               ' filesystem.\n'
                               ' .\n'
                               ' This package contains the shared libraries necessary to run '
                               'programs\n'
                               ' compiled with libproc2.',
                'Essential': 'no',
                'Homepage': 'https://gitlab.com/procps-ng/procps',
                'Installed-Size': '237',
                'Maintainer': 'Craig Small <csmall@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Replaces': 'procps (<< 1:3.3.2-1)',
                'Section': 'libs',
                'Source': 'procps',
                'Status': 'install ok installed',
                'Summary': 'library for accessing process information from /proc',
                'Version': '2:4.0.4-9'},
 'libprotobuf-c1': {'Architecture': 'amd64',
                    'Depends': 'libc6 (>= 2.14)',
                    'Description': 'Protocol Buffers C shared library (protobuf-c)\n'
                                   ' Protocol Buffers are a flexible, efficient, automated '
                                   'mechanism for\n'
                                   ' serializing structured data - similar to XML, but smaller, '
                                   'faster, and\n'
                                   ' simpler. You define how you want your data to be structured '
                                   'once, then you can\n'
                                   ' use special generated source code to easily write and read '
                                   'your structured\n'
                                   ' data to and from a variety of data streams and using a '
                                   'variety of languages.\n'
                                   ' You can even update your data structure without breaking '
                                   'deployed programs\n'
                                   ' that are compiled against the "old" format.\n'
                                   ' .\n'
                                   ' This is the "protobuf-c" implementation of Protocol Buffers '
                                   'in C.\n'
                                   ' .\n'
                                   ' This package contains the shared library.',
                    'Essential': 'no',
                    'Homepage': 'https://github.com/protobuf-c/protobuf-c',
                    'Installed-Size': '62',
                    'Maintainer': 'Robert Edmonds <edmonds@debian.org>',
                    'Multi-Arch': 'same',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Section': 'libs',
                    'Source': 'protobuf-c',
                    'Status': 'install ok installed',
                    'Summary': 'Protocol Buffers C shared library (protobuf-c)',
                    'Version': '1.5.1-1'},
 'libpsl5t64': {'Architecture': 'amd64',
                'Breaks': 'libpsl5 (<< 0.21.2-1.1)',
                'Depends': 'libidn2-0 (>= 0.16), libc6 (>= 2.33), libunistring5 (>= 1.1)',
                'Description': 'Library for Public Suffix List (shared libraries)\n'
                               ' Libpsl allows checking domains against the Public Suffix List.\n'
                               " It can be used to avoid privacy-leaking 'super-cookies',\n"
                               " 'super domain' certificates, for domain highlighting purposes\n"
                               ' sorting domain lists by site and more.\n'
                               ' .\n'
                               ' Please see https://publicsuffix.org for more detailed '
                               'information.\n'
                               ' .\n'
                               ' This package contains runtime libraries.',
                'Essential': 'no',
                'Homepage': 'https://github.com/rockdaboot/libpsl',
                'Installed-Size': '100',
                'Maintainer': 'Tim Rühsen <tim.ruehsen@gmx.de>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Provides': 'libpsl5 (= 0.21.2-1.1+b1)',
                'Recommends': 'publicsuffix (>= 20150507)',
                'Replaces': 'libpsl5',
                'Section': 'libs',
                'Source': 'libpsl (0.21.2-1.1)',
                'Status': 'install ok installed',
                'Summary': 'Library for Public Suffix List (shared libraries)',
                'Version': '0.21.2-1.1+b1'},
 'libpython3-stdlib': {'Architecture': 'amd64',
                       'Depends': 'libpython3.13-stdlib (>= 3.13.5-1~)',
                       'Description': 'interactive high-level object-oriented language (default '
                                      'python3 version)\n'
                                      ' This package contains the majority of the standard library '
                                      'for the Python\n'
                                      ' language (default python3 version).\n'
                                      ' .\n'
                                      ' This package is a dependency package, which depends on '
                                      "Debian's default\n"
                                      " Python 3 version's standard library (currently v3.13).",
                       'Essential': 'no',
                       'Homepage': 'https://www.python.org/',
                       'Installed-Size': '28',
                       'Maintainer': 'Matthias Klose <doko@debian.org>',
                       'Multi-Arch': 'same',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'python',
                       'Source': 'python3-defaults',
                       'Status': 'install ok installed',
                       'Summary': 'interactive high-level object-oriented language (default '
                                  'python3 version)',
                       'Version': '3.13.5-1'},
 'libpython3.13-minimal': {'Architecture': 'amd64',
                           'Breaks': 'libpython3.13-stdlib (<< 3.13.1-3~)',
                           'Conffiles': ' /etc/python3.13/sitecustomize.py '
                                        'd6b276695157bde06a56ba1b2bc53670',
                           'Conflicts': 'binfmt-support (<< 1.1.2)',
                           'Depends': 'libc6 (>= 2.14), libssl3t64 (>= 3.4.0)',
                           'Description': 'Minimal subset of the Python language (version 3.13)\n'
                                          ' This package contains some essential modules. It is '
                                          'normally not\n'
                                          " used on it's own, but as a dependency of "
                                          'python3.13-minimal.',
                           'Essential': 'no',
                           'Installed-Size': '5452',
                           'Maintainer': 'Matthias Klose <doko@debian.org>',
                           'Multi-Arch': 'same',
                           'Priority': 'optional',
                           'Protected': 'no',
                           'Recommends': 'libpython3.13-stdlib',
                           'Replaces': 'libpython3.13-stdlib (<< 3.13.1-3~)',
                           'Section': 'python',
                           'Source': 'python3.13',
                           'Status': 'install ok installed',
                           'Summary': 'Minimal subset of the Python language (version 3.13)',
                           'Version': '3.13.5-2+deb13u5'},
 'libpython3.13-stdlib': {'Architecture': 'amd64',
                          'Depends': 'libpython3.13-minimal (= 3.13.5-2+deb13u5), media-types | '
                                     'mime-support, netbase, tzdata, libbz2-1.0, libc6 (>= 2.38), '
                                     'libdb5.3t64, libffi8 (>= 3.4), liblzma5 (>= '
                                     '5.1.1alpha+20120614), libncursesw6 (>= 6.1), libreadline8t64 '
                                     '(>= 7.0~beta), libsqlite3-0 (>= 3.36.0), libtinfo6 (>= 6), '
                                     'libuuid1 (>= 2.20.1)',
                          'Description': 'Interactive high-level object-oriented language '
                                         '(standard library, version 3.13)\n'
                                         ' Python is a high-level, interactive, object-oriented '
                                         'language. Its 3.13 version\n'
                                         ' includes an extensive class library with lots of '
                                         'goodies for\n'
                                         ' network programming, system administration, sounds and '
                                         'graphics.\n'
                                         ' .\n'
                                         " This package contains Python 3.13's standard library. "
                                         'It is normally not\n'
                                         ' used on its own, but as a dependency of python3.13.',
                          'Essential': 'no',
                          'Installed-Size': '8898',
                          'Maintainer': 'Matthias Klose <doko@debian.org>',
                          'Multi-Arch': 'same',
                          'Priority': 'optional',
                          'Protected': 'no',
                          'Section': 'python',
                          'Source': 'python3.13',
                          'Status': 'install ok installed',
                          'Summary': 'Interactive high-level object-oriented language (standard '
                                     'library, version 3.13)',
                          'Version': '3.13.5-2+deb13u5'},
 'libreadline8t64': {'Architecture': 'amd64',
                     'Breaks': 'libreadline8 (<< 8.2-6)',
                     'Depends': 'readline-common, libc6 (>= 2.38), libtinfo6 (>= 6)',
                     'Description': 'GNU readline and history libraries, run-time libraries\n'
                                    ' The GNU readline library aids in the consistency of user '
                                    'interface\n'
                                    ' across discrete programs that need to provide a command '
                                    'line\n'
                                    ' interface.\n'
                                    ' .\n'
                                    ' The GNU history library provides a consistent user interface '
                                    'for\n'
                                    ' recalling lines of previously typed input.',
                     'Essential': 'no',
                     'Homepage': 'https://tiswww.case.edu/php/chet/readline/rltop.html',
                     'Installed-Size': '485',
                     'Maintainer': 'Matthias Klose <doko@debian.org>',
                     'Multi-Arch': 'same',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Provides': 'libreadline8 (= 8.2-6)',
                     'Replaces': 'libreadline8',
                     'Section': 'libs',
                     'Source': 'readline',
                     'Status': 'install ok installed',
                     'Summary': 'GNU readline and history libraries, run-time libraries',
                     'Version': '8.2-6'},
 'librtmp1': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.34), libgmp10 (>= 2:6.3.0+dfsg), libgnutls30t64 (>= 3.8.1), '
                         'libhogweed6t64, libnettle8t64, zlib1g (>= 1:1.1.4)',
              'Description': 'toolkit for RTMP streams (shared library)\n'
                             ' A small dumper for media content streamed over the RTMP protocol '
                             "(like BBC's\n"
                             ' iPlayer high quality streams). Supplying an RTMP URL will result in '
                             'a dumped\n'
                             ' flv file, which can be played/transcoded with standard tools.\n'
                             ' .\n'
                             ' This package contains the shared libraries, header files needed by\n'
                             ' programs that want to use librtmp.',
              'Essential': 'no',
              'Homepage': 'http://rtmpdump.mplayerhq.hu/',
              'Installed-Size': '144',
              'Maintainer': 'Debian Multimedia Maintainers <debian-multimedia@lists.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'rtmpdump (2.4+20151223.gitfa8646d.1-2)',
              'Status': 'install ok installed',
              'Summary': 'toolkit for RTMP streams (shared library)',
              'Version': '2.4+20151223.gitfa8646d.1-2+b5'},
 'libsasl2-2': {'Architecture': 'amd64',
                'Depends': 'libsasl2-modules-db (>= 2.1.28+dfsg1-9), libc6 (>= 2.38), libssl3t64 '
                           '(>= 3.0.0)',
                'Description': 'Cyrus SASL - authentication abstraction library\n'
                               ' This is the Cyrus SASL API implementation, version 2.1.\n'
                               ' .\n'
                               ' SASL is the Simple Authentication and Security Layer, a method '
                               'for\n'
                               ' adding authentication support to connection-based protocols. To '
                               'use\n'
                               ' SASL, a protocol includes a command for identifying and\n'
                               ' authenticating a user to a server and for optionally negotiating\n'
                               ' protection of subsequent protocol interactions. If its use is\n'
                               ' negotiated, a security layer is inserted between the protocol and '
                               'the\n'
                               ' connection. See RFC 2222 for more information.\n'
                               ' .\n'
                               ' Any of: ANONYMOUS, SCRAM, CRAM-MD5, DIGEST-MD5, GSSAPI (MIT or '
                               'Heimdal\n'
                               ' Kerberos 5), NTLM, OTP, PLAIN, or LOGIN can be used.',
                'Essential': 'no',
                'Homepage': 'https://www.cyrusimap.org/sasl/',
                'Installed-Size': '156',
                'Maintainer': 'Debian Cyrus Team <team+cyrus@tracker.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Recommends': 'libsasl2-modules (>= 2.1.28+dfsg1-9)',
                'Replaces': 'libsasl2',
                'Section': 'libs',
                'Source': 'cyrus-sasl2',
                'Status': 'install ok installed',
                'Summary': 'Cyrus SASL - authentication abstraction library',
                'Version': '2.1.28+dfsg1-9'},
 'libsasl2-modules-db': {'Architecture': 'amd64',
                         'Depends': 'libc6 (>= 2.14), libdb5.3t64',
                         'Description': 'Cyrus SASL - pluggable authentication modules (DB)\n'
                                        ' This is the Cyrus SASL API implementation, version 2.1. '
                                        'See package\n'
                                        ' libsasl2-2 and RFC 2222 for more information.\n'
                                        ' .\n'
                                        ' This package provides the DB plugin, which supports '
                                        'Berkeley DB lookups.',
                         'Essential': 'no',
                         'Homepage': 'https://www.cyrusimap.org/sasl/',
                         'Installed-Size': '70',
                         'Maintainer': 'Debian Cyrus Team <team+cyrus@tracker.debian.org>',
                         'Multi-Arch': 'same',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Section': 'libs',
                         'Source': 'cyrus-sasl2',
                         'Status': 'install ok installed',
                         'Summary': 'Cyrus SASL - pluggable authentication modules (DB)',
                         'Version': '2.1.28+dfsg1-9'},
 'libseccomp2': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.14)',
                 'Description': 'high level interface to Linux seccomp filter\n'
                                ' This library provides a high level interface to constructing, '
                                'analyzing\n'
                                ' and installing seccomp filters via a BPF passed to the Linux '
                                "Kernel's\n"
                                ' prctl() syscall.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/seccomp/libseccomp',
                 'Installed-Size': '201',
                 'Maintainer': 'Kees Cook <kees@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'libseccomp',
                 'Status': 'install ok installed',
                 'Summary': 'high level interface to Linux seccomp filter',
                 'Version': '2.6.0-2'},
 'libselinux1': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.38), libpcre2-8-0 (>= 10.22)',
                 'Description': 'SELinux runtime shared libraries\n'
                                ' This package provides the shared libraries for '
                                'Security-enhanced\n'
                                ' Linux that provides interfaces (e.g. library functions for the\n'
                                ' SELinux kernel APIs like getcon(), other support functions like\n'
                                ' getseuserbyname()) to SELinux-aware applications. '
                                'Security-enhanced\n'
                                ' Linux is a patch of the Linux kernel and a number of utilities '
                                'with\n'
                                ' enhanced security functionality designed to add mandatory '
                                'access\n'
                                ' controls to Linux.  The Security-enhanced Linux kernel contains '
                                'new\n'
                                ' architectural components originally developed to improve the '
                                'security\n'
                                ' of the Flask operating system. These architectural components '
                                'provide\n'
                                ' general support for the enforcement of many kinds of mandatory '
                                'access\n'
                                ' control policies, including those based on the concepts of Type\n'
                                ' Enforcement, Role-based Access Control, and Multi-level '
                                'Security.\n'
                                ' .\n'
                                ' libselinux1 provides an API for SELinux applications to get and '
                                'set\n'
                                ' process and file security contexts and to obtain security '
                                'policy\n'
                                ' decisions.  Required for any applications that use the SELinux\n'
                                ' API. libselinux may use the shared libsepol to manipulate the '
                                'binary\n'
                                ' policy if necessary (e.g. to downgrade the policy format to an '
                                'older\n'
                                ' version supported by the kernel) when loading policy.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/SELinuxProject',
                 'Installed-Size': '229',
                 'Maintainer': 'Debian SELinux maintainers <selinux-devel@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'libselinux',
                 'Status': 'install ok installed',
                 'Summary': 'SELinux runtime shared libraries',
                 'Version': '3.8.1-1'},
 'libsemanage-common': {'Architecture': 'all',
                        'Conffiles': ' /etc/selinux/semanage.conf 8e8dfac33a09c1b53ca08bf6d4201b10',
                        'Description': 'Common files for SELinux policy management libraries\n'
                                       ' This package provides the common files used by the shared '
                                       'libraries\n'
                                       ' for SELinux policy management.\n'
                                       ' .\n'
                                       ' Security-enhanced Linux is a patch of the Linux kernel '
                                       'and a\n'
                                       ' number of utilities with enhanced security functionality '
                                       'designed to\n'
                                       ' add mandatory access controls to Linux.  The '
                                       'Security-enhanced Linux\n'
                                       ' kernel contains new architectural components originally '
                                       'developed to\n'
                                       ' improve the security of the Flask operating system. '
                                       'These\n'
                                       ' architectural components provide general support for the '
                                       'enforcement\n'
                                       ' of many kinds of mandatory access control policies, '
                                       'including those\n'
                                       ' based on the concepts of Type Enforcement, Role-based '
                                       'Access\n'
                                       ' Control, and Multi-level Security.',
                        'Essential': 'no',
                        'Homepage': 'https://selinuxproject.org',
                        'Installed-Size': '21',
                        'Maintainer': 'Debian SELinux maintainers '
                                      '<selinux-devel@lists.alioth.debian.org>',
                        'Multi-Arch': 'foreign',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Section': 'libs',
                        'Source': 'libsemanage',
                        'Status': 'install ok installed',
                        'Summary': 'Common files for SELinux policy management libraries',
                        'Version': '3.8.1-1'},
 'libsemanage2': {'Architecture': 'amd64',
                  'Depends': 'libsemanage-common (>= 3.8.1-1), libaudit1 (>= 1:2.2.1), libbz2-1.0, '
                             'libc6 (>= 2.38), libselinux1 (>= 3.8.1), libsepol2 (>= 3.8.1)',
                  'Description': 'SELinux policy management library\n'
                                 ' This package provides the shared libraries for SELinux policy '
                                 'management.\n'
                                 ' It uses libsepol for binary policy manipulation and libselinux '
                                 'for\n'
                                 " interacting with the SELinux system.  It also exec's helper "
                                 'programs\n'
                                 ' for loading policy and for checking whether the file_contexts\n'
                                 ' configuration is valid (load_policy and setfiles from\n'
                                 ' policycoreutils) presently, although this may change at least '
                                 'for the\n'
                                 ' bootstrapping case\n'
                                 ' .\n'
                                 ' Security-enhanced Linux is a patch of the Linux kernel and a\n'
                                 ' number of utilities with enhanced security functionality '
                                 'designed to\n'
                                 ' add mandatory access controls to Linux.  The Security-enhanced '
                                 'Linux\n'
                                 ' kernel contains new architectural components originally '
                                 'developed to\n'
                                 ' improve the security of the Flask operating system. These\n'
                                 ' architectural components provide general support for the '
                                 'enforcement\n'
                                 ' of many kinds of mandatory access control policies, including '
                                 'those\n'
                                 ' based on the concepts of Type Enforcement, Role-based Access\n'
                                 ' Control, and Multi-level Security.',
                  'Essential': 'no',
                  'Homepage': 'https://selinuxproject.org',
                  'Installed-Size': '313',
                  'Maintainer': 'Debian SELinux maintainers '
                                '<selinux-devel@lists.alioth.debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'libsemanage',
                  'Status': 'install ok installed',
                  'Summary': 'SELinux policy management library',
                  'Version': '3.8.1-1'},
 'libsepol2': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.38)',
               'Description': 'SELinux library for manipulating binary security policies\n'
                              ' Security-enhanced Linux is a patch of the Linux kernel and a '
                              'number\n'
                              ' of utilities with enhanced security functionality designed to add\n'
                              ' mandatory access controls to Linux.  The Security-enhanced Linux\n'
                              ' kernel contains new architectural components originally developed '
                              'to\n'
                              ' improve the security of the Flask operating system. These\n'
                              ' architectural components provide general support for the '
                              'enforcement\n'
                              ' of many kinds of mandatory access control policies, including '
                              'those\n'
                              ' based on the concepts of Type Enforcement®, Role-based Access\n'
                              ' Control, and Multi-level Security.\n'
                              ' .\n'
                              ' libsepol provides an API for the manipulation of SELinux binary '
                              'policies.\n'
                              ' It is used by checkpolicy (the policy compiler) and similar tools, '
                              'as well\n'
                              ' as by programs like load_policy that need to perform specific '
                              'transformations\n'
                              ' on binary policies such as customizing policy boolean settings.',
               'Essential': 'no',
               'Homepage': 'https://selinuxproject.org',
               'Installed-Size': '835',
               'Maintainer': 'Debian SELinux maintainers <selinux-devel@lists.alioth.debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'libsepol',
               'Status': 'install ok installed',
               'Summary': 'SELinux library for manipulating binary security policies',
               'Version': '3.8.1-1'},
 'libsigsegv2': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.4)',
                 'Description': 'Library for handling page faults in a portable way\n'
                                ' GNU libsigsegv is a library that allows handling page faults in '
                                'a\n'
                                ' portable way. It is used e.g. for generational garbage '
                                'collectors\n'
                                ' and stack overflow handlers.\n'
                                ' .\n'
                                ' This package contains the shared library.',
                 'Essential': 'no',
                 'Homepage': 'https://www.gnu.org/software/libsigsegv/',
                 'Installed-Size': '64',
                 'Maintainer': 'Debian Common Lisp Team <debian-common-lisp@lists.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'libsigsegv (2.14-1)',
                 'Status': 'install ok installed',
                 'Summary': 'Library for handling page faults in a portable way',
                 'Version': '2.14-1+b2'},
 'libslang2': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.38)',
               'Description': 'S-Lang programming library - runtime version\n'
                              " S-Lang is a C programmer's library that includes routines for the "
                              'rapid\n'
                              ' development of sophisticated, user friendly, multi-platform '
                              'applications.\n'
                              ' .\n'
                              ' This package contains only the shared library libslang.so.* and '
                              'copyright\n'
                              ' information. It is only necessary for programs that use this '
                              'library (such\n'
                              ' as jed and slrn). If you plan on doing development with S-Lang, '
                              'you will\n'
                              ' need the companion -dev package as well.',
               'Essential': 'no',
               'Homepage': 'http://www.jedsoft.org/slang/',
               'Installed-Size': '2395',
               'Maintainer': 'Alastair McKinstry <mckinstry@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'slang2 (2.3.3-5)',
               'Status': 'install ok installed',
               'Summary': 'S-Lang programming library - runtime version',
               'Version': '2.3.3-5+b2'},
 'libsmartcols1': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.38)',
                   'Description': 'smart column output alignment library\n'
                                  ' This smart column output alignment library is used by fdisk '
                                  'utilities.',
                   'Essential': 'no',
                   'Homepage': 'https://github.com/util-linux/util-linux',
                   'Installed-Size': '377',
                   'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'util-linux',
                   'Status': 'install ok installed',
                   'Summary': 'smart column output alignment library',
                   'Version': '2.41.5-0+deb13u1'},
 'libsodium23': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.34)',
                 'Description': 'Network communication, cryptography and signaturing library\n'
                                ' NaCl (pronounced "salt") is a new easy-to-use high-speed '
                                'software library for\n'
                                ' network communication, encryption, decryption, signatures, etc.\n'
                                ' .\n'
                                " NaCl's goal is to provide all of the core operations needed to "
                                'build\n'
                                ' higher-level cryptographic tools.\n'
                                ' .\n'
                                ' Sodium is a portable, cross-compilable, installable, packageable '
                                'fork of NaCl,\n'
                                ' with a compatible API.',
                 'Essential': 'no',
                 'Homepage': 'https://www.libsodium.org/',
                 'Installed-Size': '431',
                 'Maintainer': 'Laszlo Boszormenyi (GCS) <gcs@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'libsodium',
                 'Status': 'install ok installed',
                 'Summary': 'Network communication, cryptography and signaturing library',
                 'Version': '1.0.18-1+deb13u1'},
 'libsqlite3-0': {'Architecture': 'amd64',
                  'Breaks': 'crowdsec (<< 1.4), python-migrate (<< 0.11.0-4~), python3-migrate (<< '
                            '0.11.0-4~)',
                  'Depends': 'libc6 (>= 2.38)',
                  'Description': 'SQLite 3 shared library\n'
                                 ' SQLite is a C library that implements an SQL database engine.\n'
                                 ' Programs that link with the SQLite library can have SQL '
                                 'database\n'
                                 ' access without running a separate RDBMS process.',
                  'Essential': 'no',
                  'Homepage': 'https://www.sqlite.org/',
                  'Installed-Size': '1834',
                  'Maintainer': 'Laszlo Boszormenyi (GCS) <gcs@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'sqlite3',
                  'Status': 'install ok installed',
                  'Summary': 'SQLite 3 shared library',
                  'Version': '3.46.1-7+deb13u2'},
 'libss2': {'Architecture': 'amd64',
            'Breaks': 'libss2t64 (<< 1.47.0-2.4~exp1~)',
            'Depends': 'libcom-err2, libc6 (>= 2.34)',
            'Description': 'command-line interface parsing library\n'
                           ' libss provides a simple command-line interface parser which will\n'
                           ' accept input from the user, parse the command into an argv argument\n'
                           ' vector, and then dispatch it to a handler function.\n'
                           ' .\n'
                           ' It was originally inspired by the Multics SubSystem library.',
            'Essential': 'no',
            'Homepage': 'http://e2fsprogs.sourceforge.net',
            'Installed-Size': '80',
            'Maintainer': "Theodore Y. Ts'o <tytso@mit.edu>",
            'Multi-Arch': 'same',
            'Priority': 'optional',
            'Protected': 'no',
            'Provides': 'libss2t64 (= 1.47.2-3+b12)',
            'Replaces': 'e2fsprogs (<< 1.34-1), libss2t64',
            'Section': 'libs',
            'Source': 'e2fsprogs (1.47.2-3)',
            'Status': 'install ok installed',
            'Summary': 'command-line interface parsing library',
            'Version': '1.47.2-3+b12'},
 'libssh2-1t64': {'Architecture': 'amd64',
                  'Breaks': 'libssh2-1 (<< 1.11.1-1+deb13u2)',
                  'Depends': 'libc6 (>= 2.25), libssl3t64 (>= 3.0.0), zlib1g (>= 1:1.1.4)',
                  'Description': 'SSH2 client-side library\n'
                                 ' libssh2 is a client-side C library implementing the SSH2 '
                                 'protocol.\n'
                                 ' It supports regular terminal, SCP and SFTP (v1-v5) sessions;\n'
                                 ' port forwarding, X11 forwarding; password, key-based and\n'
                                 ' keyboard-interactive authentication.\n'
                                 ' .\n'
                                 ' This package contains the runtime library.',
                  'Essential': 'no',
                  'Homepage': 'https://libssh2.org/',
                  'Installed-Size': '441',
                  'Maintainer': 'Nicolas Mora <babelouest@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Provides': 'libssh2-1 (= 1.11.1-1+deb13u2)',
                  'Replaces': 'libssh2-1',
                  'Section': 'libs',
                  'Source': 'libssh2',
                  'Status': 'install ok installed',
                  'Summary': 'SSH2 client-side library',
                  'Version': '1.11.1-1+deb13u2'},
 'libssl3t64': {'Architecture': 'amd64',
                'Breaks': 'freeradius (<< 3.2.7+dfsg-1+deb13u1), libssl3 (<< 3.5.9-1~deb13u1), '
                          'openssh-client (<< 1:9.4p1), openssh-server (<< 1:9.4p1), '
                          'python3-m2crypto (<< 0.38.0-4)',
                'Depends': 'libc6 (>= 2.38), libzstd1 (>= 1.5.5), zlib1g (>= 1:1.1.4), '
                           'openssl-provider-legacy',
                'Description': 'Secure Sockets Layer toolkit - shared libraries\n'
                               " This package is part of the OpenSSL project's implementation of "
                               'the SSL\n'
                               ' and TLS cryptographic protocols for secure communication over '
                               'the\n'
                               ' Internet.\n'
                               ' .\n'
                               ' It provides the libssl and libcrypto shared libraries.',
                'Essential': 'no',
                'Homepage': 'https://openssl-library.org',
                'Installed-Size': '8125',
                'Maintainer': 'Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Provides': 'libssl3 (= 3.5.9-1~deb13u1)',
                'Replaces': 'libssl3',
                'Section': 'libs',
                'Source': 'openssl',
                'Status': 'install ok installed',
                'Summary': 'Secure Sockets Layer toolkit - shared libraries',
                'Version': '3.5.9-1~deb13u1'},
 'libstdc++6': {'Architecture': 'amd64',
                'Breaks': 'gcc-4.3 (<< 4.3.6-1), gcc-4.4 (<< 4.4.6-4), gcc-4.5 (<< 4.5.3-2)',
                'Conflicts': 'scim (<< 1.4.2-1)',
                'Depends': 'gcc-14-base (= 14.2.0-19), libc6 (>= 2.38), libgcc-s1 (>= 4.3)',
                'Description': 'GNU Standard C++ Library v3\n'
                               ' This package contains an additional runtime library for C++ '
                               'programs\n'
                               ' built with the GNU compiler.\n'
                               ' .\n'
                               ' libstdc++-v3 is a complete rewrite from the previous '
                               'libstdc++-v2, which\n'
                               ' was included up to g++-2.95. The first version of libstdc++-v3 '
                               'appeared\n'
                               ' in g++-3.0.',
                'Essential': 'no',
                'Homepage': 'http://gcc.gnu.org/',
                'Installed-Size': '3019',
                'Maintainer': 'Debian GCC Maintainers <debian-gcc@lists.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Replaces': 'libstdc++6-14-dbg (<< 4.9.0-3)',
                'Section': 'libs',
                'Source': 'gcc-14',
                'Status': 'install ok installed',
                'Summary': 'GNU Standard C++ Library v3',
                'Version': '14.2.0-19'},
 'libsystemd-shared': {'Architecture': 'amd64',
                       'Depends': 'libacl1 (>= 2.2.23), libaudit1 (>= 1:2.2.1), libblkid1 (>= '
                                  '2.30.2), libc6 (>= 2.39), libcap2 (>= 1:2.10), libcrypt1 (>= '
                                  '1:4.4.0), libmount1 (>= 2.30), libpam0g (>= 0.99.7.1), '
                                  'libseccomp2 (>= 2.4.1), libselinux1 (>= 3.1~), libssl3t64 (>= '
                                  '3.4.0)',
                       'Description': 'systemd shared private library\n'
                                      ' This internal shared library provides common code used by '
                                      'various systemd\n'
                                      ' components. It is supposed to decrease memory and disk '
                                      'footprint.\n'
                                      ' The shared library is not meant for public use and is not '
                                      'API or ABI stable.',
                       'Essential': 'no',
                       'Homepage': 'https://systemd.io',
                       'Installed-Size': '6825',
                       'Maintainer': 'Debian systemd Maintainers '
                                     '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                       'Multi-Arch': 'same',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Recommends': 'libkmod2, libzstd1',
                       'Section': 'libs',
                       'Source': 'systemd',
                       'Status': 'install ok installed',
                       'Suggests': 'libarchive13t64, libbpf1, libcryptsetup12, libdw1t64, '
                                   'libelf1t64, libfido2-1, libgcrypt20, libidn2-0, libip4tc2, '
                                   'liblz4-1, liblzma5, libp11-kit0, libpcre2-8-0, libpwquality1, '
                                   'libqrencode4, libtss2-rc0t64',
                       'Summary': 'systemd shared private library',
                       'Version': '257.13-1~deb13u1'},
 'libsystemd0': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.39), libcap2 (>= 1:2.10)',
                 'Description': 'systemd utility library\n'
                                ' This library provides APIs to interface with various system '
                                'components such as\n'
                                ' the system journal, the system service manager, D-Bus and more.',
                 'Essential': 'no',
                 'Homepage': 'https://systemd.io',
                 'Installed-Size': '1223',
                 'Maintainer': 'Debian systemd Maintainers '
                               '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'libzstd1',
                 'Section': 'libs',
                 'Source': 'systemd',
                 'Status': 'install ok installed',
                 'Suggests': 'libgcrypt20, liblz4-1, liblzma5',
                 'Summary': 'systemd utility library',
                 'Version': '257.13-1~deb13u1'},
 'libtasn1-6': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38)',
                'Description': 'Manage ASN.1 structures (runtime)\n'
                               ' Manage ASN1 (Abstract Syntax Notation One) structures.\n'
                               ' The main features of this library are:\n'
                               "   * on-line ASN1 structure management that doesn't require any C "
                               'code\n'
                               '     file generation.\n'
                               '   * off-line ASN1 structure management with C code file '
                               'generation\n'
                               '     containing an array.\n'
                               '   * DER (Distinguish Encoding Rules) encoding\n'
                               '   * no limits for INTEGER and ENUMERATED values\n'
                               ' .\n'
                               ' This package contains runtime libraries.',
                'Essential': 'no',
                'Homepage': 'https://www.gnu.org/software/libtasn1/',
                'Installed-Size': '122',
                'Maintainer': 'Debian GnuTLS Maintainers '
                              '<pkg-gnutls-maint@lists.alioth.debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Status': 'install ok installed',
                'Summary': 'Manage ASN.1 structures (runtime)',
                'Version': '4.20.0-2+deb13u1'},
 'libtext-charwidth-perl': {'Architecture': 'amd64',
                            'Depends': 'libc6 (>= 2.4), perl-base (>= 5.40.0-6), perlapi-5.40.0',
                            'Description': 'get display widths of characters on the terminal\n'
                                           ' Text::CharWidth permits one to get the display widths '
                                           'of characters\n'
                                           ' and strings on the terminal, using wcwidth() and '
                                           'wcswidth() from libc.\n'
                                           ' .\n'
                                           ' It provides mbwidth(), mbswidth(), and mblen().',
                            'Essential': 'no',
                            'Homepage': 'https://metacpan.org/release/Text-CharWidth',
                            'Installed-Size': '42',
                            'Maintainer': 'Debian Perl Group '
                                          '<pkg-perl-maintainers@lists.alioth.debian.org>',
                            'Multi-Arch': 'same',
                            'Priority': 'required',
                            'Protected': 'no',
                            'Section': 'perl',
                            'Source': 'libtext-charwidth-perl (0.04-11)',
                            'Status': 'install ok installed',
                            'Summary': 'get display widths of characters on the terminal',
                            'Version': '0.04-11+b4'},
 'libtext-wrapi18n-perl': {'Architecture': 'all',
                           'Depends': 'libtext-charwidth-perl',
                           'Description': 'internationalized substitute of Text::Wrap\n'
                                          ' The Text::WrapI18N module is a substitution for '
                                          'Text::Wrap, supporting\n'
                                          ' multibyte characters such as UTF-8, EUC-JP, and '
                                          'GB2312, fullwidth characters\n'
                                          ' such as east Asian characters, combining characters '
                                          'such as diacritical marks\n'
                                          " and Thai, and languages which don't use whitespaces "
                                          'between words such as\n'
                                          ' Chinese and Japanese.\n'
                                          ' .\n'
                                          ' It provides wrap().',
                           'Essential': 'no',
                           'Homepage': 'https://metacpan.org/release/Text-WrapI18N',
                           'Installed-Size': '26',
                           'Maintainer': 'Debian Perl Group '
                                         '<pkg-perl-maintainers@lists.alioth.debian.org>',
                           'Multi-Arch': 'no',
                           'Priority': 'required',
                           'Protected': 'no',
                           'Section': 'perl',
                           'Status': 'install ok installed',
                           'Summary': 'internationalized substitute of Text::Wrap',
                           'Version': '0.06-10'},
 'libtinfo6': {'Architecture': 'amd64',
               'Breaks': 'tmux (<< 3.3a-4)',
               'Depends': 'libc6 (>= 2.34)',
               'Description': 'shared low-level terminfo library for terminal handling\n'
                              ' The ncurses library routines are a terminal-independent method of\n'
                              ' updating character screens with reasonable optimization.\n'
                              ' .\n'
                              ' This package contains the shared low-level terminfo library.',
               'Essential': 'no',
               'Homepage': 'https://invisible-island.net/ncurses/',
               'Installed-Size': '569',
               'Maintainer': 'Ncurses Maintainers <ncurses@packages.debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'ncurses',
               'Status': 'install ok installed',
               'Summary': 'shared low-level terminfo library for terminal handling',
               'Version': '6.5+20250216-2'},
 'libtirpc-common': {'Architecture': 'all',
                     'Breaks': 'libtirpc1, libtirpc3t64 (<< 1.1.4-0.1~)',
                     'Conffiles': ' /etc/netconfig ca8db53e3af4d735335c2607d21c7195',
                     'Description': 'transport-independent RPC library - common files\n'
                                    " This package contains a port of Sun's transport-independent "
                                    'RPC library to\n'
                                    ' Linux. The library is intended as a replacement for the RPC '
                                    'code in the GNU C\n'
                                    ' library, providing among others support for RPC (and in '
                                    'turn, NFS) over IPv6.\n'
                                    ' .\n'
                                    ' This package contains the netconfig configuration file as '
                                    'well as the\n'
                                    ' associated manpage.',
                     'Essential': 'no',
                     'Homepage': 'http://sourceforge.net/projects/libtirpc',
                     'Installed-Size': '32',
                     'Maintainer': 'Josue Ortega <josue@debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Replaces': 'libtirpc1, libtirpc3t64 (<< 1.1.4-0.1~)',
                     'Section': 'libs',
                     'Source': 'libtirpc',
                     'Status': 'install ok installed',
                     'Summary': 'transport-independent RPC library - common files',
                     'Version': '1.3.6+ds-1'},
 'libtirpc3t64': {'Architecture': 'amd64',
                  'Breaks': 'libtirpc3 (<< 1.3.6+ds-1), nfs-common (<< 1:1.2.8-7), '
                            'nfs-kernel-server (<< 1:1.2.8-7)',
                  'Depends': 'libc6 (>= 2.38), libgssapi-krb5-2 (>= 1.17), libtirpc-common (>= '
                             '1.3.6+ds-1)',
                  'Description': 'transport-independent RPC library\n'
                                 " This package contains a port of Sun's transport-independent RPC "
                                 'library to\n'
                                 ' Linux. The library is intended as a replacement for the RPC '
                                 'code in the GNU C\n'
                                 ' library, providing among others support for RPC (and in turn, '
                                 'NFS) over IPv6.',
                  'Essential': 'no',
                  'Homepage': 'http://sourceforge.net/projects/libtirpc',
                  'Installed-Size': '236',
                  'Maintainer': 'Josue Ortega <josue@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Provides': 'libtirpc3 (= 1.3.6+ds-1)',
                  'Replaces': 'libtirpc3',
                  'Section': 'libs',
                  'Source': 'libtirpc',
                  'Status': 'install ok installed',
                  'Summary': 'transport-independent RPC library',
                  'Version': '1.3.6+ds-1'},
 'libuchardet0': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.14), libgcc-s1 (>= 3.0), libstdc++6 (>= 4.1.1)',
                  'Description': 'universal charset detection library - shared library\n'
                                 ' uchardet is a C language binding of the original C++ '
                                 'implementation\n'
                                 ' of the universal charset detection library by Mozilla.\n'
                                 ' .\n'
                                 ' uchardet is a encoding detector library, which takes a sequence '
                                 'of\n'
                                 ' bytes in an unknown character encoding without any additional\n'
                                 ' information, and attempts to determine the encoding of the '
                                 'text.\n'
                                 ' .\n'
                                 ' This package contains the shared library.',
                  'Essential': 'no',
                  'Homepage': 'https://www.freedesktop.org/wiki/Software/uchardet/',
                  'Installed-Size': '216',
                  'Maintainer': 'James Cowgill <jcowgill@debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'uchardet (0.0.8-1)',
                  'Status': 'install ok installed',
                  'Summary': 'universal charset detection library - shared library',
                  'Version': '0.0.8-1+b2'},
 'libudev1': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38), libcap2 (>= 1:2.10)',
              'Description': 'libudev shared library\n'
                             ' This library provides APIs to introspect and enumerate devices on '
                             'the local\n'
                             ' system.',
              'Essential': 'no',
              'Homepage': 'https://systemd.io',
              'Installed-Size': '357',
              'Maintainer': 'Debian systemd Maintainers '
                            '<pkg-systemd-maintainers@lists.alioth.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'systemd',
              'Status': 'install ok installed',
              'Suggests': 'libidn2-0',
              'Summary': 'libudev shared library',
              'Version': '257.13-1~deb13u1'},
 'libunistring5': {'Architecture': 'amd64',
                   'Depends': 'libc6 (>= 2.34)',
                   'Description': 'Unicode string library for C\n'
                                  " The 'libunistring' library implements Unicode strings (in the "
                                  'UTF-8,\n'
                                  ' UTF-16, and UTF-32 encodings), together with functions for '
                                  'Unicode\n'
                                  ' characters (character names, classifications, properties) and\n'
                                  ' functions for string processing (formatted output, width, '
                                  'word\n'
                                  ' breaks, line breaks, normalization, case folding, regular\n'
                                  ' expressions).\n'
                                  ' .\n'
                                  ' This package contains the shared library.',
                   'Essential': 'no',
                   'Homepage': 'https://www.gnu.org/software/libunistring/',
                   'Installed-Size': '2092',
                   'Maintainer': 'Jörg Frings-Fürst <debian@jff.email>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Section': 'libs',
                   'Source': 'libunistring',
                   'Status': 'install ok installed',
                   'Summary': 'Unicode string library for C',
                   'Version': '1.3-2'},
 'liburcu8t64': {'Architecture': 'amd64',
                 'Breaks': 'liburcu8 (<< 0.15.2-2)',
                 'Depends': 'libc6 (>= 2.38)',
                 'Description': 'userspace RCU (read-copy-update) library\n'
                                ' This data synchronization library provides read-side access '
                                'which scales\n'
                                ' linearly with the number of cores. It does so by allowing '
                                'multiples copies of\n'
                                ' a given data structure to live at the same time, and by '
                                'monitoring the data\n'
                                ' structure accesses to detect grace periods after which memory '
                                'reclamation is\n'
                                ' possible.',
                 'Essential': 'no',
                 'Homepage': 'https://liburcu.org/',
                 'Installed-Size': '363',
                 'Maintainer': 'Jon Bernard <jbernard@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Provides': 'liburcu8 (= 0.15.2-2)',
                 'Replaces': 'liburcu8',
                 'Section': 'libs',
                 'Source': 'liburcu',
                 'Status': 'install ok installed',
                 'Summary': 'userspace RCU (read-copy-update) library',
                 'Version': '0.15.2-2'},
 'liburing2': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.4)',
               'Description': 'Linux kernel io_uring access library - shared library\n'
                              ' This library provides helpers to setup and teardown io_uring '
                              'instances,\n'
                              ' and also a simplified interface for applications that do not need '
                              '(or\n'
                              ' want) to deal with the full kernel side implementation.\n'
                              ' .\n'
                              ' This package contains the shared library.',
               'Essential': 'no',
               'Homepage': 'https://github.com/axboe/liburing',
               'Installed-Size': '117',
               'Maintainer': 'Guillem Jover <guillem@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'libs',
               'Source': 'liburing',
               'Status': 'install ok installed',
               'Summary': 'Linux kernel io_uring access library - shared library',
               'Version': '2.9-1'},
 'libuuid1': {'Architecture': 'amd64',
              'Breaks': 'libuuid1t64 (<< 2.41.5-0+deb13u1)',
              'Depends': 'libc6 (>= 2.38)',
              'Description': 'Universally Unique ID library\n'
                             ' The libuuid library generates and parses 128-bit Universally '
                             'Unique\n'
                             ' IDs (UUIDs). A UUID is an identifier that is unique within the '
                             'space\n'
                             ' of all such identifiers across both space and time. It can be used '
                             'for\n'
                             ' multiple purposes, from tagging objects with an extremely short '
                             'lifetime\n'
                             ' to reliably identifying very persistent objects across a network.\n'
                             ' .\n'
                             ' See RFC 4122 for more information.',
              'Essential': 'no',
              'Homepage': 'https://github.com/util-linux/util-linux',
              'Installed-Size': '98',
              'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Provides': 'libuuid1t64 (= 2.41.5-0+deb13u1)',
              'Replaces': 'libuuid1t64',
              'Section': 'libs',
              'Source': 'util-linux',
              'Status': 'install ok installed',
              'Suggests': 'uuid-runtime',
              'Summary': 'Universally Unique ID library',
              'Version': '2.41.5-0+deb13u1'},
 'libuv1t64': {'Architecture': 'amd64',
               'Breaks': 'libuv1 (<< 1.48.0-1.1)',
               'Depends': 'libc6 (>= 2.38)',
               'Description': 'asynchronous event notification library - runtime library\n'
                              ' Libuv is the asynchronous library behind Node.js. Very similar to '
                              'libevent or\n'
                              ' libev, it provides the main elements for event driven systems: '
                              'watching and\n'
                              ' waiting for availability in a set of sockets, and some other '
                              'events like timers\n'
                              ' or asynchronous messages. However, libuv also comes with some '
                              'other extras\n'
                              ' like:\n'
                              '  * files watchers and asynchronous operations\n'
                              '  * a portable TCP and UDP API, as well as asynchronous DNS '
                              'resolution\n'
                              '  * processes and threads management, and a portable inter-process\n'
                              '    communications mechanism, with pipes and work queues\n'
                              '  * a plugins mechanism for loading libraries dynamically\n'
                              '  * interface with external libraries that also need to access the '
                              'I/O.\n'
                              ' .\n'
                              ' This package includes the dynamic library against which you can '
                              'link\n'
                              ' your program.',
               'Essential': 'no',
               'Homepage': 'https://github.com/libuv/libuv',
               'Installed-Size': '321',
               'Maintainer': 'Dominique Dumont <dod@debian.org>',
               'Multi-Arch': 'same',
               'Priority': 'optional',
               'Protected': 'no',
               'Provides': 'libuv1 (= 1.50.0-2)',
               'Replaces': 'libuv1',
               'Section': 'libs',
               'Source': 'libuv1',
               'Status': 'install ok installed',
               'Summary': 'asynchronous event notification library - runtime library',
               'Version': '1.50.0-2'},
 'libwrap0': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.33)',
              'Description': "Wietse Venema's TCP wrappers library\n"
                             " Wietse Venema's network logger, also known as TCPD or LOG_TCP.\n"
                             ' .\n'
                             ' These programs log the client host name of incoming telnet,\n'
                             ' ftp, rsh, rlogin, finger etc. requests.\n'
                             ' .\n'
                             ' Security options are:\n'
                             '  - access control per host, domain and/or service;\n'
                             '  - detection of host name spoofing or host address spoofing;\n'
                             '  - booby traps to implement an early-warning system.',
              'Essential': 'no',
              'Installed-Size': '110',
              'Maintainer': "Marco d'Itri <md@linux.it>",
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'tcp-wrappers',
              'Status': 'install ok installed',
              'Summary': "Wietse Venema's TCP wrappers library",
              'Version': '7.6.q-36'},
 'libwtmpdb0': {'Architecture': 'amd64',
                'Conffiles': ' /etc/logrotate.d/wtmpdb a55e14a8c5b9889d799ae2a29578ba86',
                'Depends': 'libc6 (>= 2.38), libsqlite3-0 (>= 3.5.9)',
                'Description': 'wtmp database shared library\n'
                               ' Year 2038-safe wtmp database implementation, library files.\n'
                               ' .\n'
                               ' This library provides an abstraction for reading and '
                               'manipulating\n'
                               ' wtmpdb login and reboot records.',
                'Essential': 'no',
                'Homepage': 'https://github.com/thkukuk/wtmpdb/',
                'Installed-Size': '50',
                'Maintainer': 'Andrew Bower <andrew@bower.uk>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'wtmpdb',
                'Status': 'install ok installed',
                'Summary': 'wtmp database shared library',
                'Version': '0.73.0-3+deb13u1'},
 'libxml2': {'Architecture': 'amd64',
             'Conflicts': 'w3c-dtd-xhtml',
             'Depends': 'libc6 (>= 2.38), liblzma5 (>= 5.1.1alpha+20120614), zlib1g (>= 1:1.2.3.4)',
             'Description': 'GNOME XML library\n'
                            ' XML is a metalanguage to let you design your own markup language.\n'
                            ' A regular markup language defines a way to describe information in\n'
                            ' a certain class of documents (eg HTML). XML lets you define your\n'
                            ' own customized markup languages for many classes of document. It\n'
                            " can do this because it's written in SGML, the international "
                            'standard\n'
                            ' metalanguage for markup languages.\n'
                            ' .\n'
                            ' This package provides a library providing an extensive API to '
                            'handle\n'
                            ' such XML data files.',
             'Essential': 'no',
             'Homepage': 'http://xmlsoft.org',
             'Installed-Size': '1916',
             'Maintainer': 'Debian XML/SGML Group <debian-xml-sgml-pkgs@lists.alioth.debian.org>',
             'Multi-Arch': 'same',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'libs',
             'Status': 'install ok installed',
             'Summary': 'GNOME XML library',
             'Version': '2.12.7+dfsg+really2.9.14-2.1+deb13u3'},
 'libxtables12': {'Architecture': 'amd64',
                  'Depends': 'libc6 (>= 2.34)',
                  'Description': 'netfilter xtables library\n'
                                 ' The iptables/xtables framework has been replaced by nftables. '
                                 'You should\n'
                                 ' consider migrating now.\n'
                                 ' .\n'
                                 ' However, even if a given system may be fully running on native '
                                 'nftables,\n'
                                 ' there are other reasons why libxtables might be installed. For '
                                 'one, nftables\n'
                                 ' itself uses it to be able to display old rulesets that were '
                                 'created using\n'
                                 ' xtables extensions (to help folks migrate). Other third-party '
                                 'software might\n'
                                 ' also be linked to this library.\n'
                                 ' .\n'
                                 ' This library being installed in the system should be harmless '
                                 'in any case.\n'
                                 ' .\n'
                                 ' This package contains the user-space interface to the Netfilter '
                                 'xtables\n'
                                 ' kernel framework.',
                  'Essential': 'no',
                  'Homepage': 'https://www.netfilter.org/',
                  'Installed-Size': '101',
                  'Maintainer': 'Debian Netfilter Packaging Team '
                                '<team+pkg-netfilter-team@tracker.debian.org>',
                  'Multi-Arch': 'same',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'libs',
                  'Source': 'iptables',
                  'Status': 'install ok installed',
                  'Summary': 'netfilter xtables library',
                  'Version': '1.8.11-2'},
 'libxxhash0': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.14)',
                'Description': 'shared library for xxhash\n'
                               ' xxHash is an Extremely fast Hash algorithm, running at RAM speed '
                               'limits.\n'
                               ' It successfully completes the SMHasher test suite which evaluates '
                               'collision,\n'
                               ' dispersion and randomness qualities of hash functions. Code is '
                               'highly portable,\n'
                               ' and hashes are identical on all platforms (little / big endian).\n'
                               ' .\n'
                               ' This package contains the shared library.',
                'Essential': 'no',
                'Homepage': 'https://cyan4973.github.io/xxHash',
                'Installed-Size': '92',
                'Maintainer': 'Josue Ortega <josue@debian.org>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'xxhash',
                'Status': 'install ok installed',
                'Summary': 'shared library for xxhash',
                'Version': '0.8.3-2'},
 'libyaml-0-2': {'Architecture': 'amd64',
                 'Depends': 'libc6 (>= 2.14)',
                 'Description': 'Fast YAML 1.1 parser and emitter library\n'
                                ' LibYAML is a C library for parsing and emitting data in YAML '
                                '1.1, a\n'
                                ' human-readable data serialization format.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/yaml/libyaml',
                 'Installed-Size': '147',
                 'Maintainer': 'Florian Ernst <florian@debian.org>',
                 'Multi-Arch': 'same',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'libs',
                 'Source': 'libyaml',
                 'Status': 'install ok installed',
                 'Summary': 'Fast YAML 1.1 parser and emitter library',
                 'Version': '0.2.5-2'},
 'libyyjson0': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.14)',
                'Description': 'high performance JSON library written in ANSI C\n'
                               ' Some features of the library are:\n'
                               ' .\n'
                               '  - Fast: can read or write gigabytes per second JSON data on '
                               'modern CPUs.\n'
                               '  - Portable: complies with ANSI C (C89) for cross-platform '
                               'compatibility.\n'
                               '  - Strict: complies with RFC 8259 JSON standard, ensuring strict '
                               'number format\n'
                               '    and UTF-8 validation.\n'
                               '  - Extendable: offers options to allow comments, trailing commas, '
                               'NaN/Inf, and\n'
                               '    custom memory allocator.\n'
                               '  - Accuracy: can accurately read and write int64, uint64, and '
                               'double numbers.\n'
                               '  - Flexible: supports unlimited JSON nesting levels, \\u0000 '
                               'characters, and non\n'
                               '    null-terminated strings.\n'
                               '  - Manipulation: supports querying and modifying using JSON '
                               'Pointer, JSON Patch\n'
                               '    and JSON Merge Patch.\n'
                               '  - Developer-Friendly: easy integration with only one .h and one '
                               '.c file.\n'
                               ' .\n'
                               ' This package contains the shared library.',
                'Essential': 'no',
                'Homepage': 'https://github.com/ibireme/yyjson',
                'Installed-Size': '229',
                'Maintainer': 'Carlos Henrique Lima Melara <charlesmelara@riseup.net>',
                'Multi-Arch': 'same',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'libs',
                'Source': 'yyjson (0.10.0+ds-1)',
                'Status': 'install ok installed',
                'Summary': 'high performance JSON library written in ANSI C',
                'Version': '0.10.0+ds-1+b1'},
 'libzstd1': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.34)',
              'Description': 'fast lossless compression algorithm\n'
                             ' Zstd, short for Zstandard, is a fast lossless compression '
                             'algorithm, targeting\n'
                             ' real-time compression scenarios at zlib-level compression ratio.\n'
                             ' .\n'
                             ' This package contains the shared library.',
              'Essential': 'no',
              'Homepage': 'https://github.com/facebook/zstd',
              'Installed-Size': '847',
              'Maintainer': 'RPM packaging team <team+pkg-rpm@tracker.debian.org>',
              'Multi-Arch': 'same',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'libs',
              'Source': 'libzstd',
              'Status': 'install ok installed',
              'Summary': 'fast lossless compression algorithm',
              'Version': '1.5.7+dfsg-1'},
 'linux-base': {'Architecture': 'all',
                'Breaks': 'kernel-common (<= 13.018+nmu1), linux-perf (<< 5.16.2-1~exp1)',
                'Depends': 'debconf (>= 0.5) | debconf-2.0',
                'Description': 'Linux image base package\n'
                               ' This package contains files and support scripts for all Linux\n'
                               ' images.',
                'Essential': 'no',
                'Installed-Size': '76',
                'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'optional',
                'Protected': 'no',
                'Replaces': 'kernel-common (<= 13.018+nmu1)',
                'Section': 'kernel',
                'Status': 'install ok installed',
                'Summary': 'Linux image base package',
                'Version': '4.12.1'},
 'linux-image-6.12.101+deb13-cloud-amd64': {'Architecture': 'amd64',
                                            'Breaks': 'fwupdate (<< 12-7), initramfs-tools (<< '
                                                      '0.120+deb8u2), wireless-regdb (<< '
                                                      '2019.06.03-1~)',
                                            'Conflicts': 'linux-image-6.12.101+deb13-cloud-amd64-unsigned',
                                            'Depends': 'kmod, initramfs-tools (>= 0.120+deb8u2) | '
                                                       'linux-initramfs-tool',
                                            'Description': 'Linux 6.12 for x86-64 cloud (signed)\n'
                                                           ' The Linux kernel 6.12 and modules for '
                                                           'use on cloud platforms including\n'
                                                           ' Amazon EC2, Microsoft Azure, and '
                                                           'Google Compute Engine.\n'
                                                           ' .\n'
                                                           ' The kernel image is signed for use '
                                                           'with Secure Boot.',
                                            'Essential': 'no',
                                            'Homepage': 'https://www.kernel.org/',
                                            'Installed-Size': '34621',
                                            'Maintainer': 'Debian Kernel Team '
                                                          '<debian-kernel@lists.debian.org>',
                                            'Multi-Arch': 'no',
                                            'Pre-Depends': 'linux-base (>= 4.12~)',
                                            'Priority': 'optional',
                                            'Protected': 'no',
                                            'Recommends': 'apparmor',
                                            'Replaces': 'linux-image-6.12.101+deb13-cloud-amd64-unsigned',
                                            'Section': 'kernel',
                                            'Source': 'linux-signed-amd64 (6.12.101+1)',
                                            'Status': 'install ok installed',
                                            'Suggests': 'firmware-linux-free, linux-doc-6.12, '
                                                        'debian-kernel-handbook, grub-pc | '
                                                        'grub-efi-amd64 | extlinux',
                                            'Summary': 'Linux 6.12 for x86-64 cloud (signed)',
                                            'Version': '6.12.101-1'},
 'linux-image-6.12.117+deb13-cloud-amd64': {'Architecture': 'amd64',
                                            'Breaks': 'fwupdate (<< 12-7), initramfs-tools (<< '
                                                      '0.120+deb8u2), wireless-regdb (<< '
                                                      '2019.06.03-1~)',
                                            'Conflicts': 'linux-image-6.12.117+deb13-cloud-amd64-unsigned',
                                            'Depends': 'kmod, initramfs-tools (>= 0.120+deb8u2) | '
                                                       'linux-initramfs-tool',
                                            'Description': 'Linux 6.12 for x86-64 cloud (signed)\n'
                                                           ' The Linux kernel 6.12 and modules for '
                                                           'use on cloud platforms including\n'
                                                           ' Amazon EC2, Microsoft Azure, and '
                                                           'Google Compute Engine.\n'
                                                           ' .\n'
                                                           ' The kernel image is signed for use '
                                                           'with Secure Boot.',
                                            'Essential': 'no',
                                            'Homepage': 'https://www.kernel.org/',
                                            'Installed-Size': '34930',
                                            'Maintainer': 'Debian Kernel Team '
                                                          '<debian-kernel@lists.debian.org>',
                                            'Multi-Arch': 'no',
                                            'Pre-Depends': 'linux-base (>= 4.12~)',
                                            'Priority': 'optional',
                                            'Protected': 'no',
                                            'Recommends': 'apparmor',
                                            'Replaces': 'linux-image-6.12.117+deb13-cloud-amd64-unsigned',
                                            'Section': 'kernel',
                                            'Source': 'linux-signed-amd64 (6.12.117+1)',
                                            'Status': 'install ok installed',
                                            'Suggests': 'firmware-linux-free, linux-doc-6.12, '
                                                        'debian-kernel-handbook, grub-pc | '
                                                        'grub-efi-amd64 | extlinux',
                                            'Summary': 'Linux 6.12 for x86-64 cloud (signed)',
                                            'Version': '6.12.117-1'},
 'linux-image-6.12.118+deb13-cloud-amd64': {'Architecture': 'amd64',
                                            'Breaks': 'fwupdate (<< 12-7), initramfs-tools (<< '
                                                      '0.120+deb8u2), wireless-regdb (<< '
                                                      '2019.06.03-1~)',
                                            'Conflicts': 'linux-image-6.12.118+deb13-cloud-amd64-unsigned',
                                            'Depends': 'kmod, initramfs-tools (>= 0.120+deb8u2) | '
                                                       'linux-initramfs-tool',
                                            'Description': 'Linux 6.12 for x86-64 cloud (signed)\n'
                                                           ' The Linux kernel 6.12 and modules for '
                                                           'use on cloud platforms including\n'
                                                           ' Amazon EC2, Microsoft Azure, and '
                                                           'Google Compute Engine.\n'
                                                           ' .\n'
                                                           ' The kernel image is signed for use '
                                                           'with Secure Boot.',
                                            'Essential': 'no',
                                            'Homepage': 'https://www.kernel.org/',
                                            'Installed-Size': '34960',
                                            'Maintainer': 'Debian Kernel Team '
                                                          '<debian-kernel@lists.debian.org>',
                                            'Multi-Arch': 'no',
                                            'Pre-Depends': 'linux-base (>= 4.12~)',
                                            'Priority': 'optional',
                                            'Protected': 'no',
                                            'Recommends': 'apparmor',
                                            'Replaces': 'linux-image-6.12.118+deb13-cloud-amd64-unsigned',
                                            'Section': 'kernel',
                                            'Source': 'linux-signed-amd64 (6.12.118+1)',
                                            'Status': 'install ok installed',
                                            'Suggests': 'firmware-linux-free, linux-doc-6.12, '
                                                        'debian-kernel-handbook, grub-pc | '
                                                        'grub-efi-amd64 | extlinux',
                                            'Summary': 'Linux 6.12 for x86-64 cloud (signed)',
                                            'Version': '6.12.118-1'},
 'linux-image-cloud-amd64': {'Architecture': 'amd64',
                             'Depends': 'linux-image-6.12.118+deb13-cloud-amd64 (= 6.12.118-1)',
                             'Description': 'Linux for x86-64 cloud (meta-package)\n'
                                            ' This package depends on the latest Linux kernel and '
                                            'modules for use on\n'
                                            ' cloud platforms including Amazon EC2, Microsoft '
                                            'Azure, and Google Compute\n'
                                            ' Engine.',
                             'Essential': 'no',
                             'Homepage': 'https://www.kernel.org/',
                             'Installed-Size': '13',
                             'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
                             'Multi-Arch': 'no',
                             'Priority': 'optional',
                             'Protected': 'no',
                             'Provides': 'linux-latest-modules-6.12.118+deb13-cloud-amd64, '
                                         'virtualbox-guest-modules, wireguard-modules (= 1.0.0)',
                             'Section': 'kernel',
                             'Source': 'linux-signed-amd64 (6.12.118+1)',
                             'Status': 'install ok installed',
                             'Summary': 'Linux for x86-64 cloud (meta-package)',
                             'Version': '6.12.118-1'},
 'linux-sysctl-defaults': {'Architecture': 'all',
                           'Description': 'default sysctl configuration for Linux\n'
                                          ' This package contains a sysctl configuration file '
                                          'setting some\n'
                                          ' sensible defaults for Linux.',
                           'Essential': 'no',
                           'Installed-Size': '19',
                           'Maintainer': 'Debian Kernel Team <debian-kernel@lists.debian.org>',
                           'Multi-Arch': 'foreign',
                           'Priority': 'important',
                           'Protected': 'no',
                           'Section': 'kernel',
                           'Source': 'linux-base',
                           'Status': 'install ok installed',
                           'Summary': 'default sysctl configuration for Linux',
                           'Version': '4.12.1'},
 'locales': {'Architecture': 'all',
             'Conffiles': ' /etc/locale.alias 171695b82f06f6f00e397da76492556c',
             'Depends': 'libc-bin (>> 2.41), libc-l10n (>> 2.41), debconf (>= 0.5) | debconf-2.0',
             'Description': 'GNU C Library: National Language (locale) data [support]\n'
                            ' Machine-readable data files, shared objects and programs used by '
                            'the\n'
                            ' C library for localization (l10n) and internationalization (i18n) '
                            'support.\n'
                            ' .\n'
                            ' This package contains tools to generate locale definitions from '
                            'source\n'
                            ' files (included in this package). It allows you to customize which\n'
                            ' definitions actually get generated. This is a space-saver over how '
                            'this\n'
                            ' package used to be, with all locales generated by default. This '
                            'created\n'
                            ' a package that unpacked to an excess of 30 megs.',
             'Essential': 'no',
             'Homepage': 'https://www.gnu.org/software/libc/libc.html',
             'Installed-Size': '15776',
             'Maintainer': 'GNU Libc Maintainers <debian-glibc@lists.debian.org>',
             'Multi-Arch': 'no',
             'Priority': 'standard',
             'Protected': 'no',
             'Section': 'localization',
             'Source': 'glibc',
             'Status': 'install ok installed',
             'Summary': 'GNU C Library: National Language (locale) data [support]',
             'Version': '2.41-12+deb13u5'},
 'login': {'Architecture': 'amd64',
           'Conffiles': ' /etc/pam.d/login b6129a3c1af42a9977b29f490ecd057e',
           'Depends': 'libpam-modules, libpam-runtime, libaudit1 (>= 1:2.2.1), libc6 (>= 2.38), '
                      'libcrypt1 (>= 1:4.1.0), libpam0g (>= 0.99.7.1)',
           'Description': 'system login tools\n'
                          ' This package provides support for console-based logins and for\n'
                          ' changing effective user or group IDs, including:\n'
                          '  * login, the program that invokes a user shell on a virtual '
                          'terminal,\n'
                          '  * nologin, a dummy shell for disabled user accounts,\n'
                          '  * newgrp, a program to change the effective group IDs.',
           'Essential': 'no',
           'Homepage': 'https://github.com/util-linux/util-linux',
           'Installed-Size': '287',
           'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
           'Multi-Arch': 'foreign',
           'Pre-Depends': 'login.defs (>= 1:4.16.0-1~)',
           'Priority': 'required',
           'Protected': 'yes',
           'Section': 'admin',
           'Source': 'util-linux (2.41.5-0+deb13u1)',
           'Status': 'install ok installed',
           'Summary': 'system login tools',
           'Version': '1:4.16.0-2+really2.41.5-0+deb13u1'},
 'login.defs': {'Architecture': 'all',
                'Conffiles': ' /etc/login.defs f4e7091da823fd58589e991a2f9c2d96',
                'Description': 'system user management configuration\n'
                               ' This package provides the login.defs configuration file,\n'
                               ' used by otherwise unrelated tools managing system users.',
                'Essential': 'no',
                'Homepage': 'https://github.com/shadow-maint/shadow',
                'Installed-Size': '214',
                'Maintainer': 'Shadow package maintainers '
                              '<pkg-shadow-devel@lists.alioth.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'required',
                'Protected': 'no',
                'Replaces': 'login (<< 1:4.16.0-2~)',
                'Section': 'admin',
                'Source': 'shadow',
                'Status': 'install ok installed',
                'Summary': 'system user management configuration',
                'Version': '1:4.17.4-2'},
 'logrotate': {'Architecture': 'amd64',
               'Conffiles': ' /etc/cron.daily/logrotate 31da718265eaaa2fdabcfb2743bda171\n'
                            ' /etc/logrotate.conf bb61e48721fc3fb8e58002bce2f9a571\n'
                            ' /etc/logrotate.d/btmp 55631862595faf6432786dc335eb3f44\n'
                            ' /etc/logrotate.d/wtmp 46cd7ecb1810441bd450987a976f5540',
               'Depends': 'cron | anacron | cron-daemon | systemd-sysv, libacl1 (>= 2.2.23), libc6 '
                          '(>= 2.38), libpopt0 (>= 1.14), libselinux1 (>= 3.1~)',
               'Description': 'Log rotation utility\n'
                              ' The logrotate utility is designed to simplify the administration '
                              'of\n'
                              ' log files on a system which generates a lot of log files.  '
                              'Logrotate\n'
                              ' allows for the automatic rotation compression, removal and mailing '
                              'of\n'
                              ' log files.  Logrotate can be set to handle a log file daily, '
                              'weekly,\n'
                              ' monthly or when the log file gets to a certain size.  Normally, '
                              'logrotate\n'
                              ' runs as a daily cron job.',
               'Essential': 'no',
               'Homepage': 'https://github.com/logrotate/logrotate',
               'Installed-Size': '151',
               'Maintainer': 'Christian Göttsche <cgzones@googlemail.com>',
               'Multi-Arch': 'foreign',
               'Priority': 'important',
               'Protected': 'no',
               'Section': 'admin',
               'Status': 'install ok installed',
               'Suggests': 'bsd-mailx | mailx',
               'Summary': 'Log rotation utility',
               'Version': '3.22.0-1'},
 'logsave': {'Architecture': 'amd64',
             'Breaks': 'e2fsprogs (<< 1.45.3-1)',
             'Depends': 'libc6 (>= 2.34)',
             'Description': 'save the output of a command in a log file\n'
                            ' The logsave program will execute cmd_prog with the specified\n'
                            ' argument(s), and save a copy of its output to logfile.  If the\n'
                            ' containing directory for logfile does not exist, logsave will\n'
                            ' accumulate the output in memory until it can be written out.  A '
                            'copy\n'
                            ' of the output will also be written to standard output.',
             'Essential': 'no',
             'Homepage': 'http://e2fsprogs.sourceforge.net',
             'Installed-Size': '59',
             'Maintainer': "Theodore Y. Ts'o <tytso@mit.edu>",
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Replaces': 'e2fsprogs (<< 1.45.3-1)',
             'Section': 'admin',
             'Source': 'e2fsprogs (1.47.2-3)',
             'Status': 'install ok installed',
             'Summary': 'save the output of a command in a log file',
             'Version': '1.47.2-3+b12'},
 'lsb-release': {'Architecture': 'all',
                 'Description': 'Linux Standard Base version reporting utility (minimal '
                                'implementation)\n'
                                ' The Linux Standard Base (http://www.linuxbase.org/) is a '
                                'standard\n'
                                ' core system that third-party applications written for Linux can\n'
                                ' depend upon.\n'
                                ' .\n'
                                ' The lsb_release command is a simple tool to help identify the '
                                'Linux\n'
                                ' distribution being used and its compliance with the Linux '
                                'Standard Base.\n'
                                ' .\n'
                                ' This package contains a bare-bones implementation that uses the\n'
                                ' information in /etc/os-release instead of relying on LSB '
                                'packages.',
                 'Essential': 'no',
                 'Homepage': 'https://gioele.io/lsb-release-minimal',
                 'Installed-Size': '17',
                 'Maintainer': 'Gioele Barabucci <gioele@svario.it>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'misc',
                 'Source': 'lsb-release-minimal',
                 'Status': 'install ok installed',
                 'Summary': 'Linux Standard Base version reporting utility (minimal '
                            'implementation)',
                 'Version': '12.1-1'},
 'lsof': {'Architecture': 'amd64',
          'Depends': 'liblsof0 (= 4.99.4+dfsg-2), libc6 (>= 2.34), libselinux1 (>= 3.1~), '
                     'libtirpc3t64 (>= 1.0.2)',
          'Description': 'utility to list open files\n'
                         ' Lsof is a Unix-specific diagnostic tool.  Its name stands\n'
                         ' for LiSt Open Files, and it does just that.  It lists\n'
                         ' information about any files that are open, by processes\n'
                         ' currently running on the system.\n'
                         ' .\n'
                         ' This package contains the classic lsof command line tool.',
          'Essential': 'no',
          'Homepage': 'https://github.com/lsof-org/lsof',
          'Installed-Size': '492',
          'Maintainer': 'Andres Salomon <dilinger@debian.org>',
          'Multi-Arch': 'no',
          'Priority': 'standard',
          'Protected': 'no',
          'Section': 'utils',
          'Status': 'install ok installed',
          'Summary': 'utility to list open files',
          'Version': '4.99.4+dfsg-2'},
 'man-db': {'Architecture': 'amd64',
            'Conffiles': ' /etc/apparmor.d/usr.bin.man 4f614d75041882370498f7fe2d43a44b\n'
                         ' /etc/cron.daily/man-db 62423d7fa68568c9c0aefceac182d9ea\n'
                         ' /etc/cron.weekly/man-db eebc5bb3e1dac973301570da3f453334\n'
                         ' /etc/manpath.config 6d70333de0a08c7a71018da458201eb6',
            'Conflicts': 'man',
            'Depends': 'bsdextrautils | bsdmainutils (<< 12.1.1~), groff-base, debconf (>= 0.5) | '
                       'debconf-2.0, libc6 (>= 2.38), libgdbm6t64 (>= 1.16), libpipeline1 (>= '
                       '1.5.0), libseccomp2 (>= 2.1.0), zlib1g (>= 1:1.1.4)',
            'Description': 'tools for reading manual pages\n'
                           ' This package provides the man command, the primary way of examining '
                           'the\n'
                           ' system help files (manual pages). Other utilities provided include '
                           'the\n'
                           ' whatis and apropos commands for searching the manual page database, '
                           'the\n'
                           ' manpath utility for determining the manual page search path, and the\n'
                           ' maintenance utilities mandb, catman and zsoelim. man-db uses the '
                           'groff\n'
                           ' suite of programs to format and display the manual pages.',
            'Essential': 'no',
            'Homepage': 'https://man-db.gitlab.io/man-db/',
            'Installed-Size': '3153',
            'Maintainer': 'Colin Watson <cjwatson@debian.org>',
            'Multi-Arch': 'foreign',
            'Priority': 'important',
            'Protected': 'no',
            'Provides': 'man, man-browser',
            'Replaces': 'man',
            'Section': 'doc',
            'Status': 'install ok installed',
            'Suggests': 'apparmor, groff, less, www-browser',
            'Summary': 'tools for reading manual pages',
            'Version': '2.13.1-1'},
 'manpages': {'Architecture': 'all',
              'Breaks': 'initscripts (<< 3.0.0-1), inn2-dev (<< 2.6.5-1), manpages-dev (<< 5.09-2)',
              'Description': 'Manual pages about using a GNU/Linux system\n'
                             ' This package contains GNU/Linux manual pages for these sections:\n'
                             '  4 = Devices (e.g. hd, sd).\n'
                             '  5 = File formats and protocols, syntaxes of several system\n'
                             '      files (e.g. wtmp, /etc/passwd, nfs).\n'
                             '  7 = Conventions and standards, macro packages, etc.\n'
                             '      (e.g. nroff, ascii).\n'
                             ' .\n'
                             ' Beside the intro man page describing the section, a few manual\n'
                             ' pages from sections 1,6 and 8 are also provided.\n'
                             ' .\n'
                             ' The man pages describe syntaxes of several system files.',
              'Essential': 'no',
              'Homepage': 'https://www.kernel.org/doc/man-pages/',
              'Installed-Size': '1668',
              'Maintainer': 'Dr. Tobias Quathamer <toddy@debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'standard',
              'Protected': 'no',
              'Replaces': 'initscripts (<< 3.0.0-1), inn2-dev (<< 2.6.5-1), manpages-dev (<< '
                          '5.09-2)',
              'Section': 'doc',
              'Status': 'install ok installed',
              'Suggests': 'man-browser',
              'Summary': 'Manual pages about using a GNU/Linux system',
              'Version': '6.9.1-1'},
 'mariadb-client': {'Architecture': 'amd64',
                    'Breaks': 'mariadb-client-10.0, mariadb-client-10.1, mariadb-client-10.2, '
                              'mariadb-client-10.3, mariadb-client-10.4, mariadb-client-10.5, '
                              'mariadb-client-10.6, mariadb-client-5.5, mariadb-client-compat (<< '
                              '1:11.8.9+ds-0+deb13u1), mariadb-client-core (<< '
                              '1:11.8.9+ds-0+deb13u1), mariadb-client-core-10.0, '
                              'mariadb-client-core-10.1, mariadb-client-core-10.2, '
                              'mariadb-client-core-10.3, mariadb-client-core-10.4, '
                              'mariadb-client-core-10.5, mariadb-client-core-10.6, mariadb-server '
                              '(<< 1:11.8.9+ds-0+deb13u1), mariadb-server-10.0, '
                              'mariadb-server-10.1, mariadb-server-10.2, mariadb-server-10.3, '
                              'mariadb-server-10.4, mariadb-server-10.5 (<< 1:10.11), '
                              'mariadb-server-10.6, mysql-client-5.5, mysql-client-5.6, '
                              'mysql-client-5.7, mysql-client-8.0, mysql-client-core (<< 9.9~), '
                              'mysql-server-5.5, mysql-server-5.7, mysql-server-core (<< 9.9~), '
                              'mysql-server-core-8.0, percona-server-server-5.6, '
                              'percona-xtradb-cluster-server-5.6, '
                              'percona-xtradb-cluster-server-5.7',
                    'Conffiles': ' /etc/mysql/mariadb.conf.d/50-client.cnf '
                                 'a8028d231dad4d2658bfd8b0db11f85e\n'
                                 ' /etc/mysql/mariadb.conf.d/50-mariadb-clients.cnf '
                                 '4053917ba6f381811d49188c5803bcdf\n'
                                 ' /etc/mysql/mariadb.conf.d/60-galera.cnf '
                                 '655c85e18aeac0f013c8a87c6d182180',
                    'Conflicts': 'mysql-client-core-5.5, mysql-client-core-5.6, '
                                 'mysql-client-core-5.7, mysql-client-core-8.0, mytop, '
                                 'virtual-mysql-client',
                    'Depends': 'debianutils (>= 1.6), libconfig-inifiles-perl, mariadb-client-core '
                               '(>= 1:11.8.9+ds-0+deb13u1), perl:any, libc6 (>= 2.38), libgcc-s1 '
                               '(>= 3.0), libpcre2-posix3 (>= 10.34), libssl3t64 (>= 3.0.0), '
                               'libstdc++6 (>= 14), zlib1g (>= 1:1.2.0)',
                    'Description': 'MariaDB database client binaries\n'
                                   ' MariaDB is a fast, stable and true multi-user, multi-threaded '
                                   'SQL database\n'
                                   ' server. SQL (Structured Query Language) is the most popular '
                                   'database query\n'
                                   ' language in the world. The main goals of MariaDB are speed, '
                                   'robustness and\n'
                                   ' ease of use.\n'
                                   ' .\n'
                                   ' This package includes the client binaries and the additional '
                                   'tools\n'
                                   ' innotop and mariadb-report (mysqlreport).',
                    'Essential': 'no',
                    'Homepage': 'https://mariadb.org/',
                    'Installed-Size': '63924',
                    'Maintainer': 'Debian MySQL Maintainers '
                                  '<pkg-mysql-maint@lists.alioth.debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'virtual-mysql-client',
                    'Recommends': 'libdbd-mariadb-perl | libdbd-mysql-perl, libdbi-perl, '
                                  'libterm-readkey-perl',
                    'Replaces': 'mariadb-client-10.0, mariadb-client-10.1, mariadb-client-10.2, '
                                'mariadb-client-10.3, mariadb-client-10.4, mariadb-client-10.5, '
                                'mariadb-client-10.6, mariadb-client-5.5, mariadb-client-compat '
                                '(<< 1:11.8.9+ds-0+deb13u1), mariadb-client-core (<< '
                                '1:11.8.9+ds-0+deb13u1), mariadb-client-core-10.0, '
                                'mariadb-client-core-10.1, mariadb-client-core-10.2, '
                                'mariadb-client-core-10.3, mariadb-client-core-10.4, '
                                'mariadb-client-core-10.5, mariadb-client-core-10.6, '
                                'mariadb-server (<< 1:11.8.9+ds-0+deb13u1), mariadb-server-10.0, '
                                'mariadb-server-10.1, mariadb-server-10.2, mariadb-server-10.3, '
                                'mariadb-server-10.4, mariadb-server-10.5 (<< 1:10.11), '
                                'mariadb-server-10.6, mysql-client-5.5, mysql-client-5.6, '
                                'mysql-client-5.7, mysql-client-8.0, mysql-client-core (<< 9.9~), '
                                'mysql-server-5.5, mysql-server-5.7, mysql-server-core (<< 9.9~), '
                                'mysql-server-core-8.0, mytop, percona-server-server-5.6, '
                                'percona-xtradb-cluster-server-5.6, '
                                'percona-xtradb-cluster-server-5.7, virtual-mysql-client',
                    'Section': 'database',
                    'Source': 'mariadb',
                    'Status': 'install ok installed',
                    'Summary': 'MariaDB database client binaries',
                    'Version': '1:11.8.9+ds-0+deb13u1'},
 'mariadb-client-core': {'Architecture': 'amd64',
                         'Breaks': 'mariadb-client-10.0, mariadb-client-core-10.0, '
                                   'mariadb-client-core-10.1, mariadb-client-core-10.2, '
                                   'mariadb-client-core-10.3, mariadb-client-core-10.4, '
                                   'mariadb-client-core-10.5, mariadb-client-core-10.6, '
                                   'mariadb-client-core-5.5, mariadb-server-10.0, '
                                   'mariadb-server-10.1, mariadb-server-core (<< '
                                   '1:11.8.9+ds-0+deb13u1), mariadb-server-core-10.3, '
                                   'mariadb-server-core-10.4, mariadb-server-core-10.5, '
                                   'mariadb-server-core-10.6, mysql-client-core (<< 9.9~), '
                                   'mysql-client-core-5.5, mysql-client-core-5.6, '
                                   'mysql-client-core-5.7, mysql-client-core-8.0, '
                                   'mysql-cluster-community-client-plugins, mysql-server-core (<< '
                                   '9.9~), mysql-server-core-5.5, mysql-server-core-5.6, '
                                   'mysql-server-core-5.7, mysql-server-core-8.0, '
                                   'percona-server-server-5.6, percona-server-server-5.7, '
                                   'percona-server-server-8.0, percona-xtradb-cluster-server-5.6, '
                                   'percona-xtradb-cluster-server-5.7, '
                                   'percona-xtradb-cluster-server-8.0',
                         'Conflicts': 'mysql-client-5.5, mysql-client-5.6, mysql-client-5.7, '
                                      'mysql-client-8.0, virtual-mysql-client-core',
                         'Depends': 'libmariadb3 (>= 10.5.4), mariadb-common (>= '
                                    '1:11.8.9+ds-0+deb13u1), libc6 (>= 2.38), libedit2 (>= '
                                    '2.11-20080614-0), libgcc-s1 (>= 3.0), libncurses6 (>= 6), '
                                    'libssl3t64 (>= 3.0.0), libstdc++6 (>= 4.1.1), libtinfo6 (>= '
                                    '6), zlib1g (>= 1:1.1.4)',
                         'Description': 'MariaDB database core client binaries\n'
                                        ' MariaDB is a fast, stable and true multi-user, '
                                        'multi-threaded SQL database\n'
                                        ' server. SQL (Structured Query Language) is the most '
                                        'popular database query\n'
                                        ' language in the world. The main goals of MariaDB are '
                                        'speed, robustness and\n'
                                        ' ease of use.\n'
                                        ' .\n'
                                        ' This package includes the core client files, as used by '
                                        'Akonadi.',
                         'Essential': 'no',
                         'Homepage': 'https://mariadb.org/',
                         'Installed-Size': '14879',
                         'Maintainer': 'Debian MySQL Maintainers '
                                       '<pkg-mysql-maint@lists.alioth.debian.org>',
                         'Multi-Arch': 'no',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Provides': 'virtual-mysql-client-core',
                         'Replaces': 'mariadb-client-10.0, mariadb-client-core-10.0, '
                                     'mariadb-client-core-10.1, mariadb-client-core-10.2, '
                                     'mariadb-client-core-10.3, mariadb-client-core-10.4, '
                                     'mariadb-client-core-10.5, mariadb-client-core-10.6, '
                                     'mariadb-client-core-5.5, mariadb-server-10.0, '
                                     'mariadb-server-10.1, mariadb-server-core (<< '
                                     '1:11.8.9+ds-0+deb13u1), mariadb-server-core-10.3, '
                                     'mariadb-server-core-10.4, mariadb-server-core-10.5, '
                                     'mariadb-server-core-10.6, mysql-client-core (<< 9.9~), '
                                     'mysql-client-core-5.5, mysql-client-core-5.6, '
                                     'mysql-client-core-5.7, mysql-client-core-8.0, '
                                     'mysql-cluster-community-client-plugins, mysql-server-core '
                                     '(<< 9.9~), mysql-server-core-5.5, mysql-server-core-5.6, '
                                     'mysql-server-core-5.7, mysql-server-core-8.0, '
                                     'percona-server-server-5.6, percona-server-server-5.7, '
                                     'percona-server-server-8.0, '
                                     'percona-xtradb-cluster-server-5.6, '
                                     'percona-xtradb-cluster-server-5.7, '
                                     'percona-xtradb-cluster-server-8.0, virtual-mysql-client-core',
                         'Section': 'database',
                         'Source': 'mariadb',
                         'Status': 'install ok installed',
                         'Summary': 'MariaDB database core client binaries',
                         'Version': '1:11.8.9+ds-0+deb13u1'},
 'mariadb-common': {'Architecture': 'all',
                    'Conffiles': ' /etc/mysql/mariadb.cnf f78499dd07dccc3238cc15dd937b87bb',
                    'Depends': 'mysql-common (>= 5.6.25)',
                    'Description': 'MariaDB database common config files '
                                   '(/etc/mysql/mariadb.conf.d/)\n'
                                   ' MariaDB is a fast, stable and true multi-user, multi-threaded '
                                   'SQL database\n'
                                   ' server. SQL (Structured Query Language) is the most popular '
                                   'database query\n'
                                   ' language in the world. The main goals of MariaDB are speed, '
                                   'robustness and\n'
                                   ' ease of use.\n'
                                   ' .\n'
                                   ' This package includes configuration files common to all '
                                   'MariaDB programs.',
                    'Essential': 'no',
                    'Homepage': 'https://mariadb.org/',
                    'Installed-Size': '71',
                    'Maintainer': 'Debian MySQL Maintainers '
                                  '<pkg-mysql-maint@lists.alioth.debian.org>',
                    'Multi-Arch': 'foreign',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Section': 'database',
                    'Source': 'mariadb',
                    'Status': 'install ok installed',
                    'Summary': 'MariaDB database common config files (/etc/mysql/mariadb.conf.d/)',
                    'Version': '1:11.8.9+ds-0+deb13u1'},
 'mariadb-server': {'Architecture': 'amd64',
                    'Breaks': 'cqrlog (<< 1.9.0-5~), galera-3 (<< 26.4), handlersocket-mysql-5.5, '
                              'mariadb-galera-server, mariadb-galera-server-10.0, '
                              'mariadb-galera-server-5.5, mariadb-server-10.0, '
                              'mariadb-server-10.1, mariadb-server-10.2, mariadb-server-10.3, '
                              'mariadb-server-10.4, mariadb-server-10.5 (<< 1:10.11), '
                              'mariadb-server-10.6, mariadb-server-5.5, '
                              'mariadb-tokudb-engine-10.0, mariadb-tokudb-engine-10.1, '
                              'mariadb-tokudb-engine-5.5, mysql-client-5.5, mysql-client-5.7, '
                              'mysql-client-core (<< 9.9~), mysql-client-core-8.0, mysql-server '
                              '(<< 9.9~), mysql-server-5.5, mysql-server-5.6, mysql-server-5.7, '
                              'mysql-server-8.0, mysql-server-core (<< 9.9~)',
                    'Conffiles': ' /etc/apparmor.d/usr.sbin.mariadbd '
                                 'dacafa122cb26bc12319782acc6aff47\n'
                                 ' /etc/init.d/mariadb 630ae8109b947bb8e568f15e61bbee43\n'
                                 ' /etc/logcheck/ignore.d.paranoid/mariadb-server '
                                 'e0e3191cc12a25fdd6f57889a204295d\n'
                                 ' /etc/logcheck/ignore.d.server/mariadb-server '
                                 '4f612f8c23f0463cf34ccbd851009388\n'
                                 ' /etc/logcheck/ignore.d.workstation/mariadb-server '
                                 '4f612f8c23f0463cf34ccbd851009388\n'
                                 ' /etc/logrotate.d/mariadb 49670a0dd1a32de2d7e2ea49bac8c5ab\n'
                                 ' /etc/mysql/debian-start b78bb748e7597d84be0f362fa7c5f13a\n'
                                 ' /etc/mysql/mariadb.conf.d/50-mysqld_safe.cnf '
                                 'ae130218a23989c3a504c95831610b4b\n'
                                 ' /etc/mysql/mariadb.conf.d/50-server.cnf '
                                 '2802b3fb90ac1fc563b5f98602ca96e4\n'
                                 ' /etc/security/user_map.conf 126cbe3b479937c707031f9576702be9',
                    'Conflicts': 'handlersocket-mysql-5.5, mariadb-tokudb-engine-10.0, '
                                 'mariadb-tokudb-engine-10.1, mariadb-tokudb-engine-5.5, '
                                 'mysql-server-core-5.5, mysql-server-core-5.6, '
                                 'mysql-server-core-5.7, mysql-server-core-8.0, '
                                 'percona-server-server-5.6, percona-xtradb-cluster-server-5.6, '
                                 'percona-xtradb-cluster-server-5.7, virtual-mysql-server',
                    'Depends': 'galera-4 (>= 26.4), gawk, iproute2, libdbi-perl, lsof, '
                               'mariadb-client (>= 1:11.8.9+ds-0+deb13u1), mariadb-server-core (>= '
                               '1:11.8.9+ds-0+deb13u1), passwd, perl (>= 5.6), psmisc, rsync, '
                               'socat, debconf (>= 0.5) | debconf-2.0, libc6 (>= 2.38), libgcc-s1 '
                               '(>= 3.0), libpam0g (>= 0.99.7.1), libssl3t64 (>= 3.0.0), '
                               'libstdc++6 (>= 14), zlib1g (>= 1:1.1.4)',
                    'Description': 'MariaDB database server binaries\n'
                                   ' MariaDB is a fast, stable and true multi-user, multi-threaded '
                                   'SQL database\n'
                                   ' server. SQL (Structured Query Language) is the most popular '
                                   'database query\n'
                                   ' language in the world. The main goals of MariaDB are speed, '
                                   'robustness and\n'
                                   ' ease of use.\n'
                                   ' .\n'
                                   ' This package includes the server binaries.',
                    'Essential': 'no',
                    'Homepage': 'https://mariadb.org/',
                    'Installed-Size': '53807',
                    'Maintainer': 'Debian MySQL Maintainers '
                                  '<pkg-mysql-maint@lists.alioth.debian.org>',
                    'Multi-Arch': 'no',
                    'Pre-Depends': 'adduser (>= 3.40), debconf, mariadb-common (>= '
                                   '1:11.8.9+ds-0+deb13u1), procps, init-system-helpers (>= 1.54~)',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'virtual-mysql-server',
                    'Recommends': 'libhtml-template-perl, mariadb-plugin-provider-bzip2, '
                                  'mariadb-plugin-provider-lz4, mariadb-plugin-provider-lzma, '
                                  'mariadb-plugin-provider-lzo, mariadb-plugin-provider-snappy, pv',
                    'Replaces': 'handlersocket-mysql-5.5, mariadb-galera-server, '
                                'mariadb-galera-server-10.0, mariadb-galera-server-5.5, '
                                'mariadb-server-10.0, mariadb-server-10.1, mariadb-server-10.2, '
                                'mariadb-server-10.3, mariadb-server-10.4, mariadb-server-10.5 (<< '
                                '1:10.11), mariadb-server-10.6, mariadb-server-5.5, '
                                'mariadb-tokudb-engine-10.0, mariadb-tokudb-engine-10.1, '
                                'mariadb-tokudb-engine-5.5, mysql-client-5.5, mysql-client-5.7, '
                                'mysql-client-core (<< 9.9~), mysql-client-core-8.0, mysql-server '
                                '(<< 9.9~), mysql-server-5.5, mysql-server-5.6, mysql-server-5.7, '
                                'mysql-server-8.0, mysql-server-core (<< 9.9~), '
                                'percona-server-server-5.6, percona-xtradb-cluster-server-5.6, '
                                'percona-xtradb-cluster-server-5.7, virtual-mysql-server',
                    'Section': 'database',
                    'Source': 'mariadb',
                    'Status': 'install ok installed',
                    'Suggests': 'mariadb-test, netcat-openbsd',
                    'Summary': 'MariaDB database server binaries',
                    'Version': '1:11.8.9+ds-0+deb13u1'},
 'mariadb-server-core': {'Architecture': 'amd64',
                         'Breaks': 'mariadb-client-10.1, mariadb-server-10.0, mariadb-server-10.1, '
                                   'mariadb-server-10.2, mariadb-server-10.3, mariadb-server-10.4, '
                                   'mariadb-server-10.5 (<< 1:10.11), mariadb-server-compat (<< '
                                   '1:11.8.9+ds-0+deb13u1), mariadb-server-core-10.0, '
                                   'mariadb-server-core-10.1, mariadb-server-core-10.2, '
                                   'mariadb-server-core-10.3, mariadb-server-core-10.4, '
                                   'mariadb-server-core-10.5, mariadb-server-core-10.6, '
                                   'mariadb-server-core-5.5, mysql-client-5.5, mysql-client-5.6, '
                                   'mysql-server-core (<< 9.9~), mysql-server-core-5.5, '
                                   'mysql-server-core-5.6, mysql-server-core-5.7, '
                                   'mysql-server-core-8.0, percona-server-server-5.6, '
                                   'percona-xtradb-cluster-server-5.6, '
                                   'percona-xtradb-cluster-server-5.7',
                         'Conflicts': 'mariadb-galera-server-5.5, mysql-server-5.5, '
                                      'mysql-server-5.6, mysql-server-5.7, mysql-server-8.0, '
                                      'virtual-mysql-server-core',
                         'Depends': 'mariadb-common (>= 1:11.8.9+ds-0+deb13u1), libaio1t64 (>= '
                                    '0.3.93), libc6 (>= 2.38), libcrypt1 (>= 1:4.1.0), libgcc-s1 '
                                    '(>= 3.0), libnuma1 (>= 2.0.11), libpcre2-8-0 (>= 10.22), '
                                    'libssl3t64 (>= 3.0.0), libstdc++6 (>= 14), libsystemd0 (>= '
                                    '227), liburing2 (>= 2.3), zlib1g (>= 1:1.2.0)',
                         'Description': 'MariaDB database core server files\n'
                                        ' MariaDB is a fast, stable and true multi-user, '
                                        'multi-threaded SQL database\n'
                                        ' server. SQL (Structured Query Language) is the most '
                                        'popular database query\n'
                                        ' language in the world. The main goals of MariaDB are '
                                        'speed, robustness and\n'
                                        ' ease of use.\n'
                                        ' .\n'
                                        ' This package includes the core server files, as used by '
                                        'Akonadi.',
                         'Essential': 'no',
                         'Homepage': 'https://mariadb.org/',
                         'Installed-Size': '46412',
                         'Maintainer': 'Debian MySQL Maintainers '
                                       '<pkg-mysql-maint@lists.alioth.debian.org>',
                         'Multi-Arch': 'no',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Provides': 'virtual-mysql-server-core',
                         'Replaces': 'mariadb-client-10.1, mariadb-server (<< '
                                     '1:11.8.9+ds-0+deb13u1), mariadb-server-10.0, '
                                     'mariadb-server-10.1, mariadb-server-10.2, '
                                     'mariadb-server-10.3, mariadb-server-10.4, '
                                     'mariadb-server-10.5 (<< 1:10.11), mariadb-server-10.6, '
                                     'mariadb-server-compat (<< 1:11.8.9+ds-0+deb13u1), '
                                     'mariadb-server-core-10.0, mariadb-server-core-10.1, '
                                     'mariadb-server-core-10.2, mariadb-server-core-10.3, '
                                     'mariadb-server-core-10.4, mariadb-server-core-10.5, '
                                     'mariadb-server-core-10.6, mariadb-server-core-5.5, '
                                     'mysql-client-5.5, mysql-client-5.6, mysql-client-5.7, '
                                     'mysql-client-8.0, mysql-server-core (<< 9.9~), '
                                     'mysql-server-core-5.5, mysql-server-core-5.6, '
                                     'mysql-server-core-5.7, mysql-server-core-8.0, '
                                     'percona-server-server-5.6, '
                                     'percona-xtradb-cluster-server-5.6, '
                                     'percona-xtradb-cluster-server-5.7, virtual-mysql-server-core',
                         'Section': 'database',
                         'Source': 'mariadb',
                         'Status': 'install ok installed',
                         'Summary': 'MariaDB database core server files',
                         'Version': '1:11.8.9+ds-0+deb13u1'},
 'mawk': {'Architecture': 'amd64',
          'Depends': 'libc6 (>= 2.38)',
          'Description': 'Pattern scanning and text processing language\n'
                         ' Mawk is an interpreter for the AWK Programming Language. The AWK\n'
                         ' language is useful for manipulation of data files, text retrieval and\n'
                         ' processing, and for prototyping and experimenting with algorithms. '
                         'Mawk\n'
                         ' is a new awk meaning it implements the AWK language as defined in Aho,\n'
                         ' Kernighan and Weinberger, The AWK Programming Language, Addison-Wesley\n'
                         ' Publishing, 1988. (Hereafter referred to as the AWK book.) Mawk '
                         'conforms\n'
                         ' to the POSIX 1003.2 (draft 11.3) definition of the AWK language\n'
                         ' which contains a few features not described in the AWK book, and mawk\n'
                         ' provides a small number of extensions.\n'
                         ' .\n'
                         ' Mawk is smaller and much faster than gawk. It has some compile-time\n'
                         ' limits such as NF = 32767 and sprintf buffer = 1020.',
          'Essential': 'no',
          'Homepage': 'https://invisible-island.net/mawk/',
          'Installed-Size': '292',
          'Maintainer': 'Boyuan Yang <byang@debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'required',
          'Protected': 'no',
          'Provides': 'awk',
          'Section': 'interpreters',
          'Status': 'install ok installed',
          'Summary': 'Pattern scanning and text processing language',
          'Version': '1.3.4.20250131-1'},
 'media-types': {'Architecture': 'all',
                 'Breaks': 'mime-support (<< 3.65)',
                 'Conffiles': ' /etc/mime.types e82584dba9cd994ba21979bdb32d746e',
                 'Description': 'List of standard media types and their usual file extension\n'
                                ' This package installs the configuration file /etc/mime.types, '
                                'that lists\n'
                                ' standard media types (originally known as "MIME" types) and '
                                'their usual file\n'
                                ' extension.  This provides a simple way for programs to have a '
                                'first guess at a\n'
                                " file's content.  On standard Debian desktop systems, one will "
                                'also find more\n'
                                ' sophisticated tools, for instance provided by the "file" and '
                                '"xdg-utils"\n'
                                ' packages.\n'
                                ' .\n'
                                ' The /etc/mime.types file is compiled by hand using mostly '
                                'information provided\n'
                                ' by the Internet Assigned Numbers Authority (IANA).',
                 'Essential': 'no',
                 'Installed-Size': '98',
                 'Maintainer': 'Mime-Support Packagers '
                               '<team+debian-mimesupport-packagers@tracker.debian.org>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'standard',
                 'Protected': 'no',
                 'Replaces': 'mime-support (<< 3.65)',
                 'Section': 'net',
                 'Status': 'install ok installed',
                 'Summary': 'List of standard media types and their usual file extension',
                 'Version': '13.0.0'},
 'mokutil': {'Architecture': 'amd64',
             'Depends': 'libc6 (>= 2.34), libcrypt1 (>= 1:4.1.0), libefivar1t64 (>= 38), '
                        'libkeyutils1 (>= 1.5.9), libssl3t64 (>= 3.0.0)',
             'Description': 'tools for manipulating machine owner keys\n'
                            ' This program provides the means to enroll and erase the machine '
                            'owner\n'
                            ' keys (MOK) stored in the database of shim.',
             'Essential': 'no',
             'Installed-Size': '79',
             'Maintainer': 'Debian UEFI Maintainers <debian-efi@lists.debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Summary': 'tools for manipulating machine owner keys',
             'Version': '0.7.2-1'},
 'mount': {'Architecture': 'amd64',
           'Description': 'tools for mounting and manipulating filesystems\n'
                          ' This package provides the mount(8), umount(8), swapon(8),\n'
                          ' swapoff(8), and losetup(8) commands.',
           'Essential': 'no',
           'Homepage': 'https://github.com/util-linux/util-linux',
           'Installed-Size': '497',
           'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
           'Multi-Arch': 'foreign',
           'Pre-Depends': 'libblkid1 (= 2.41.5-0+deb13u1), libc6 (>= 2.38), libmount1 (= '
                          '2.41.5-0+deb13u1), libselinux1 (>= 3.1~), libsmartcols1 (= '
                          '2.41.5-0+deb13u1)',
           'Priority': 'required',
           'Protected': 'no',
           'Section': 'admin',
           'Source': 'util-linux',
           'Status': 'install ok installed',
           'Suggests': 'nfs-common',
           'Summary': 'tools for mounting and manipulating filesystems',
           'Version': '2.41.5-0+deb13u1'},
 'mysql-common': {'Architecture': 'all',
                  'Breaks': 'mariadb-common (<< 10.0.20-3~)',
                  'Conffiles': ' /etc/mysql/conf.d/mysql.cnf 61e0993270966cc6bc96b46c01ade21f\n'
                               ' /etc/mysql/conf.d/mysqldump.cnf 20890decb4486ce539753193908fb356\n'
                               ' /etc/mysql/my.cnf.fallback cfe2bc1819d5e200eca8ca6912f714af',
                  'Conflicts': 'mariadb-server-5.5, mysql-common-5.6, mysql-server-5.5, '
                               'percona-xtradb-cluster-common-5.5',
                  'Description': 'MySQL database common files, e.g. /etc/mysql/my.cnf\n'
                                 ' MySQL is a fast, stable and true multi-user, multi-threaded SQL '
                                 'database\n'
                                 ' server. SQL (Structured Query Language) is the most popular '
                                 'database query\n'
                                 ' language in the world. The main goals of MySQL are speed, '
                                 'robustness and\n'
                                 ' ease of use.\n'
                                 ' .\n'
                                 ' This package includes files needed by all versions of the '
                                 'client library,\n'
                                 ' e.g. /etc/mysql/my.cnf.',
                  'Essential': 'no',
                  'Installed-Size': '33',
                  'Maintainer': 'Debian MySQL Maintainers '
                                '<pkg-mysql-maint@lists.alioth.debian.org>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Provides': 'mysql-common-5.6',
                  'Replaces': 'mariadb-server-5.5, mysql-common-5.6, mysql-server-5.5, '
                              'percona-xtradb-cluster-common-5.5',
                  'Section': 'database',
                  'Source': 'mysql-defaults (1.1.1)',
                  'Status': 'install ok installed',
                  'Summary': 'MySQL database common files, e.g. /etc/mysql/my.cnf',
                  'Version': '5.8+1.1.1'},
 'nano': {'Architecture': 'amd64',
          'Breaks': 'nano-tiny (<< 2.8.6-2)',
          'Conffiles': ' /etc/nanorc b30e7a873df86d742e539d3e3f2a3826',
          'Conflicts': 'pico',
          'Depends': 'libc6 (>= 2.38), libncursesw6 (>= 6), libtinfo6 (>= 6)',
          'Description': 'small, friendly text editor inspired by Pico\n'
                         ' GNU nano is an easy-to-use text editor originally designed as a '
                         'replacement\n'
                         ' for Pico, the ncurses-based editor from the non-free mailer package '
                         'Pine\n'
                         ' (itself now available under the Apache License as Alpine).\n'
                         ' .\n'
                         ' However, GNU nano also implements many features missing in Pico, '
                         'including:\n'
                         '  - undo/redo\n'
                         '  - line numbering\n'
                         '  - syntax coloring\n'
                         '  - soft-wrapping of overlong lines\n'
                         '  - selecting text by holding Shift\n'
                         '  - interactive search and replace (with regular expression support)\n'
                         '  - a go-to line (and column) command\n'
                         '  - support for multiple file buffers\n'
                         '  - auto-indentation\n'
                         '  - tab completion of filenames and search terms\n'
                         '  - toggling features while running\n'
                         '  - and full internationalization support',
          'Essential': 'no',
          'Homepage': 'https://www.nano-editor.org/',
          'Installed-Size': '2839',
          'Maintainer': 'Jordi Mallach <jordi@debian.org>',
          'Multi-Arch': 'no',
          'Priority': 'important',
          'Protected': 'no',
          'Replaces': 'nano-tiny (<< 2.8.6-2), pico',
          'Section': 'editors',
          'Status': 'install ok installed',
          'Suggests': 'hunspell',
          'Summary': 'small, friendly text editor inspired by Pico',
          'Version': '8.4-1+deb13u1'},
 'ncurses-base': {'Architecture': 'all',
                  'Breaks': 'cryptsetup-initramfs (<< 2:2.6.1), ncurses-term (<< 6.4+20230625), '
                            'neovim (<< 0.6.0), vim-common (<< 2:9.0.1000-2)',
                  'Conffiles': ' /etc/terminfo/README 45b6df19fb5e21f55717482fa7a30171',
                  'Description': 'basic terminal type definitions\n'
                                 ' The ncurses library routines are a terminal-independent method '
                                 'of\n'
                                 ' updating character screens with reasonable optimization.\n'
                                 ' .\n'
                                 ' This package contains terminfo data files to support the most '
                                 'common types of\n'
                                 ' terminal, including ansi, dumb, linux, rxvt, screen, sun, '
                                 'vt100, vt102, vt220,\n'
                                 ' vt52, and xterm.',
                  'Essential': 'yes',
                  'Homepage': 'https://invisible-island.net/ncurses/',
                  'Installed-Size': '389',
                  'Maintainer': 'Ncurses Maintainers <ncurses@packages.debian.org>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'required',
                  'Protected': 'no',
                  'Provides': 'ncurses-runtime',
                  'Replaces': 'ncurses-term (<< 6.4+20230603)',
                  'Section': 'misc',
                  'Source': 'ncurses',
                  'Status': 'install ok installed',
                  'Summary': 'basic terminal type definitions',
                  'Version': '6.5+20250216-2'},
 'ncurses-bin': {'Architecture': 'amd64',
                 'Description': 'terminal-related programs and man pages\n'
                                ' The ncurses library routines are a terminal-independent method '
                                'of\n'
                                ' updating character screens with reasonable optimization.\n'
                                ' .\n'
                                ' This package contains the programs used for manipulating the '
                                'terminfo\n'
                                ' database and individual terminfo entries, as well as some '
                                'programs for\n'
                                ' resetting terminals and such.',
                 'Essential': 'yes',
                 'Homepage': 'https://invisible-island.net/ncurses/',
                 'Installed-Size': '665',
                 'Maintainer': 'Ncurses Maintainers <ncurses@packages.debian.org>',
                 'Multi-Arch': 'foreign',
                 'Pre-Depends': 'libc6 (>= 2.34), libtinfo6 (>= 6.4+20230603)',
                 'Priority': 'required',
                 'Protected': 'no',
                 'Section': 'utils',
                 'Source': 'ncurses',
                 'Status': 'install ok installed',
                 'Summary': 'terminal-related programs and man pages',
                 'Version': '6.5+20250216-2'},
 'net-tools': {'Architecture': 'amd64',
               'Depends': 'libc6 (>= 2.38), libselinux1 (>= 3.1~)',
               'Description': 'NET-3 networking toolkit\n'
                              ' This package includes the important tools for controlling the '
                              'network\n'
                              ' subsystem of the Linux kernel.  This includes arp, ifconfig, '
                              'netstat,\n'
                              ' rarp, nameif and route.  Additionally, this package contains '
                              'utilities\n'
                              ' relating to particular network hardware types (plipconfig, '
                              'slattach,\n'
                              ' mii-tool) and advanced aspects of IP configuration (iptunnel, '
                              'ipmaddr).\n'
                              ' .\n'
                              " In the upstream package 'hostname' and friends are included. Those "
                              'are\n'
                              ' not installed by this package, since there is a special '
                              '"hostname*.deb".',
               'Essential': 'no',
               'Homepage': 'http://sourceforge.net/projects/net-tools/',
               'Installed-Size': '988',
               'Maintainer': 'net-tools Team <team+net-tools@tracker.debian.org>',
               'Multi-Arch': 'foreign',
               'Priority': 'important',
               'Protected': 'no',
               'Section': 'net',
               'Status': 'install ok installed',
               'Summary': 'NET-3 networking toolkit',
               'Version': '2.10-1.3'},
 'netbase': {'Architecture': 'all',
             'Breaks': 'ebtables (<< 2.0.11-2)',
             'Conffiles': ' /etc/ethertypes 73ca398498fe517e724cc9238612e10d\n'
                          ' /etc/protocols 0c247591a720f534fe543401bd4844d6\n'
                          ' /etc/rpc 2d7748cd0feba2e43ee52d4d7f834188\n'
                          ' /etc/services c7e42bc25f943cb5e1e9e7efdbd23783',
             'Description': 'Basic TCP/IP networking system\n'
                            ' This package provides the necessary infrastructure for basic TCP/IP '
                            'based\n'
                            ' networking.\n'
                            ' .\n'
                            ' In particular, it supplies common name-to-number mappings in '
                            '/etc/services,\n'
                            ' /etc/rpc, /etc/protocols and /etc/ethertypes.',
             'Essential': 'no',
             'Installed-Size': '35',
             'Maintainer': "Marco d'Itri <md@linux.it>",
             'Multi-Arch': 'foreign',
             'Priority': 'important',
             'Protected': 'no',
             'Replaces': 'ebtables (<< 2.0.11-2)',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Summary': 'Basic TCP/IP networking system',
             'Version': '6.5'},
 'netcat-openbsd': {'Architecture': 'amd64',
                    'Depends': 'libbsd0 (>= 0.2.0), libc6 (>= 2.38)',
                    'Description': 'TCP/IP swiss army knife\n'
                                   ' A simple Unix utility which reads and writes data across '
                                   'network connections\n'
                                   ' using TCP or UDP protocol. It is designed to be a reliable '
                                   '"back-end" tool\n'
                                   ' that can be used directly or easily driven by other programs '
                                   'and scripts. At\n'
                                   ' the same time it is a feature-rich network debugging and '
                                   'exploration tool,\n'
                                   ' since it can create almost any kind of connection you would '
                                   'need and has\n'
                                   ' several interesting built-in capabilities.\n'
                                   ' .\n'
                                   ' This package contains the OpenBSD rewrite of netcat, '
                                   'including support for\n'
                                   ' IPv6, proxies, and Unix sockets.',
                    'Essential': 'no',
                    'Installed-Size': '109',
                    'Maintainer': 'Guilhem Moulin <guilhem@debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'important',
                    'Protected': 'no',
                    'Provides': 'netcat',
                    'Section': 'net',
                    'Status': 'install ok installed',
                    'Summary': 'TCP/IP swiss army knife',
                    'Version': '1.229-1'},
 'netplan-generator': {'Architecture': 'amd64',
                       'Breaks': 'netplan.io (<< 0.106.1-8~)',
                       'Depends': 'libc6 (>= 2.34), libglib2.0-0t64 (>= 2.70.0), libnetplan1 (= '
                                  '1.1.2-7), systemd (>= 248~)',
                       'Description': 'Declarative network configuration for various backends at '
                                      'boot\n'
                                      ' Netplan reads YAML network configuration files which are '
                                      'written\n'
                                      ' by administrators, installers, cloud image instantiations, '
                                      'or other OS\n'
                                      ' deployments. During early boot it then generates backend '
                                      'specific\n'
                                      ' configuration files in /run to hand off control of devices '
                                      'to a particular\n'
                                      ' networking daemon.\n'
                                      ' .\n'
                                      ' Currently supported backends are networkd and '
                                      'NetworkManager.\n'
                                      ' .\n'
                                      ' This package provides a systemd-generator to configure '
                                      'various networking\n'
                                      ' daemons at boot time.',
                       'Essential': 'no',
                       'Homepage': 'https://netplan.io/',
                       'Installed-Size': '291',
                       'Maintainer': 'Debian Networking Team <team+networking@tracker.debian.org>',
                       'Multi-Arch': 'foreign',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Replaces': 'netplan.io (<< 0.106.1-8~)',
                       'Section': 'net',
                       'Source': 'netplan.io',
                       'Status': 'install ok installed',
                       'Suggests': 'network-manager | wpasupplicant, openvswitch-switch, iw',
                       'Summary': 'Declarative network configuration for various backends at boot',
                       'Version': '1.1.2-7'},
 'netplan.io': {'Architecture': 'amd64',
                'Depends': 'python3:any, libc6 (>= 2.34), libglib2.0-0t64 (>= 2.70.0), libnetplan1 '
                           '(= 1.1.2-7), libsystemd0 (>= 243), ethtool, iproute2, '
                           'netplan-generator, python3-netplan, python3-yaml, systemd (>= 248~), '
                           'udev',
                'Description': 'Declarative network configuration for various backends at runtime\n'
                               ' Netplan reads YAML network configuration files which are written\n'
                               ' by administrators, installers, cloud image instantiations, or '
                               'other OS\n'
                               ' deployments. During early boot it then generates backend '
                               'specific\n'
                               ' configuration files in /run to hand off control of devices to a '
                               'particular\n'
                               ' networking daemon.\n'
                               ' .\n'
                               ' Currently supported backends are networkd and NetworkManager.\n'
                               ' .\n'
                               ' This package provides a runtime CLI to control the Netplan '
                               'backends,\n'
                               ' e.g. to re-generate configuration or apply changes.',
                'Essential': 'no',
                'Homepage': 'https://netplan.io/',
                'Installed-Size': '340',
                'Maintainer': 'Debian Networking Team <team+networking@tracker.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'optional',
                'Protected': 'no',
                'Recommends': 'python3-rich',
                'Section': 'net',
                'Status': 'install ok installed',
                'Suggests': 'systemd-resolved',
                'Summary': 'Declarative network configuration for various backends at runtime',
                'Version': '1.1.2-7'},
 'nginx': {'Architecture': 'amd64',
           'Breaks': 'nginx-core (<< 1.22.1-6~), nginx-extras (<< 1.22.1-6~), nginx-light (<< '
                     '1.22.1-6~)',
           'Depends': 'libc6 (>= 2.34), libcrypt1 (>= 1:4.1.0), libpcre2-8-0 (>= 10.22), '
                      'libssl3t64 (>= 3.0.0), zlib1g (>= 1:1.1.4), iproute2, nginx-common (= '
                      '1.26.3-3+deb13u11)',
           'Description': 'small, powerful, scalable web/proxy server\n'
                          ' Nginx ("engine X") is a high-performance web and reverse proxy server\n'
                          ' created by Igor Sysoev. It can be used both as a standalone web '
                          'server\n'
                          ' and as a proxy to reduce the load on back-end HTTP or mail servers.',
           'Essential': 'no',
           'Homepage': 'https://nginx.org',
           'Installed-Size': '1556',
           'Maintainer': 'Debian Nginx Maintainers <pkg-nginx-maintainers@alioth-lists.debian.net>',
           'Multi-Arch': 'no',
           'Priority': 'optional',
           'Protected': 'no',
           'Provides': 'httpd, httpd-cgi, nginx-abi-1.26.3-1',
           'Replaces': 'nginx-core (<< 1.22.1-6~), nginx-extras (<< 1.22.1-6~), nginx-light (<< '
                       '1.22.1-6~)',
           'Section': 'httpd',
           'Status': 'install ok installed',
           'Summary': 'small, powerful, scalable web/proxy server',
           'Version': '1.26.3-3+deb13u11'},
 'nginx-common': {'Architecture': 'all',
                  'Breaks': 'nginx (<< 1.22.1-8)',
                  'Conffiles': ' /etc/default/nginx 596fbc1f5712caaa02e8c799a4e2a01f\n'
                               ' /etc/init.d/nginx 290f6f12a12bc8e882bc5af46c1bfe7c\n'
                               ' /etc/logrotate.d/nginx b29112f9480a70fa7de2729ff39923e2\n'
                               ' /etc/nginx/fastcgi.conf 74e91892a9e591cde6d65c3e8e7e5fb2\n'
                               ' /etc/nginx/fastcgi_params d4fe70d397348c37f086219021ac9b0d\n'
                               ' /etc/nginx/koi-utf 3e338aca6a53a5420fc791b5ef86f64c\n'
                               ' /etc/nginx/koi-win bfa0b80381fed2b1dfcf617b0ba204ec\n'
                               ' /etc/nginx/mime.types 0dee7492b294fcd97e640f478c146c1a\n'
                               ' /etc/nginx/nginx.conf fadf2b090b18f83f2ec4ae6813d86719\n'
                               ' /etc/nginx/proxy_params f981a958660df0c24906c5260d7e401c\n'
                               ' /etc/nginx/scgi_params 550f60006b87f280d3a1340396240d39\n'
                               ' /etc/nginx/sites-available/default '
                               'f1f26aef86f90a484f3a2f46ccc46ff6\n'
                               ' /etc/nginx/snippets/fastcgi-php.conf '
                               '828e5bd1f3de7b3ef0e6856598b2a8c0\n'
                               ' /etc/nginx/snippets/snakeoil.conf '
                               '0a8bff8a55d8ec9d002e1b8460d2d64f\n'
                               ' /etc/nginx/uwsgi_params 0913e8f60373cfe818bc7402d4d5126d\n'
                               ' /etc/nginx/win-utf 0f39cbfca77d4f3bb5d33f009a514c71\n'
                               ' /etc/ufw/applications.d/nginx 061c9f65eeb9bedaa7b31382254d365e',
                  'Depends': 'debconf (>= 0.5) | debconf-2.0',
                  'Description': 'small, powerful, scalable web/proxy server - common files\n'
                                 ' Nginx ("engine X") is a high-performance web and reverse proxy '
                                 'server\n'
                                 ' created by Igor Sysoev. It can be used both as a standalone web '
                                 'server\n'
                                 ' and as a proxy to reduce the load on back-end HTTP or mail '
                                 'servers.\n'
                                 ' .\n'
                                 ' This package contains base configuration files used by all '
                                 'versions of\n'
                                 ' nginx.',
                  'Essential': 'no',
                  'Homepage': 'https://nginx.org',
                  'Installed-Size': '305',
                  'Maintainer': 'Debian Nginx Maintainers '
                                '<pkg-nginx-maintainers@alioth-lists.debian.net>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Replaces': 'nginx (<< 1.22.1-8)',
                  'Section': 'httpd',
                  'Source': 'nginx',
                  'Status': 'install ok installed',
                  'Suggests': 'fcgiwrap, nginx-doc, ssl-cert',
                  'Summary': 'small, powerful, scalable web/proxy server - common files',
                  'Version': '1.26.3-3+deb13u11'},
 'openssh-client': {'Architecture': 'amd64',
                    'Breaks': 'openssh-sk-helper',
                    'Conffiles': ' /etc/ssh/ssh_config 0f05748bffda634f4fb2b23dce8db1c4',
                    'Conflicts': 'sftp',
                    'Depends': 'adduser, init-system-helpers (>= 1.66~), passwd, libc6 (>= 2.38), '
                               'libedit2 (>= 2.11-20080614-0), libfido2-1 (>= 1.8.0), '
                               'libgssapi-krb5-2 (>= 1.17), libselinux1 (>= 3.1~), libssl3t64 (>= '
                               '3.0.0), zlib1g (>= 1:1.1.4)',
                    'Description': 'secure shell (SSH) client, for secure access to remote '
                                   'machines\n'
                                   ' This is the portable version of OpenSSH, a free '
                                   'implementation of\n'
                                   ' the Secure Shell protocol as specified by the IETF secsh '
                                   'working\n'
                                   ' group.\n'
                                   ' .\n'
                                   ' Ssh (Secure Shell) is a program for logging into a remote '
                                   'machine\n'
                                   ' and for executing commands on a remote machine.\n'
                                   ' It provides secure encrypted communications between two '
                                   'untrusted\n'
                                   ' hosts over an insecure network. X11 connections and arbitrary '
                                   'TCP/IP\n'
                                   ' ports can also be forwarded over the secure channel.\n'
                                   ' It can be used to provide applications with a secure '
                                   'communication\n'
                                   ' channel.\n'
                                   ' .\n'
                                   ' This package provides the ssh, scp and sftp clients, the '
                                   'ssh-agent\n'
                                   ' and ssh-add programs to make public key authentication more '
                                   'convenient,\n'
                                   ' and the ssh-keygen, ssh-keyscan, ssh-copy-id and ssh-argv0 '
                                   'utilities.\n'
                                   ' .\n'
                                   ' In some countries it may be illegal to use any encryption at '
                                   'all\n'
                                   ' without a special permit.\n'
                                   ' .\n'
                                   ' ssh replaces the insecure rsh, rcp and rlogin programs, which '
                                   'are\n'
                                   ' obsolete for most purposes.',
                    'Essential': 'no',
                    'Homepage': 'https://www.openssh.com/',
                    'Installed-Size': '5011',
                    'Maintainer': 'Debian OpenSSH Maintainers <debian-ssh@lists.debian.org>',
                    'Multi-Arch': 'foreign',
                    'Priority': 'standard',
                    'Protected': 'no',
                    'Provides': 'ssh-client',
                    'Recommends': 'xauth',
                    'Replaces': 'openssh-sk-helper, ssh, ssh-krb5',
                    'Section': 'net',
                    'Source': 'openssh',
                    'Status': 'install ok installed',
                    'Suggests': 'keychain, libpam-ssh, monkeysphere, ssh-askpass',
                    'Summary': 'secure shell (SSH) client, for secure access to remote machines',
                    'Version': '1:10.0p1-7+deb13u4'},
 'openssh-server': {'Architecture': 'amd64',
                    'Breaks': 'runit (<< 2.1.2-51~)',
                    'Conffiles': ' /etc/default/ssh 500e3cf069fe9a7b9936108eb9d9c035\n'
                                 ' /etc/init.d/ssh 3649a6fe8c18ad1d5245fd91737de507\n'
                                 ' /etc/pam.d/sshd 72487a556c4f0e23fd25ce21fc294ca8\n'
                                 ' /etc/ssh/moduli c98cdde8efe28fedcde0028e61b5a53c\n'
                                 ' /etc/sv/ssh/.meta/installed d41d8cd98f00b204e9800998ecf8427e\n'
                                 ' /etc/sv/ssh/finish f5f032f6f3e569c821346294d410b636\n'
                                 ' /etc/sv/ssh/log/run 63e0ec3e1080dafc68d6d71d42b150a9\n'
                                 ' /etc/sv/ssh/run 411f69ac55d12f0c98998552846b1c78\n'
                                 ' /etc/ufw/applications.d/openssh-server '
                                 '486b78d54b93cc9fdc950c1d52ff479e',
                    'Conflicts': 'sftp, ssh-socks, ssh2',
                    'Depends': 'libpam-modules, libpam-runtime, lsb-base, openssh-client (= '
                               '1:10.0p1-7+deb13u4), openssh-sftp-server, procps, ucf, debconf (>= '
                               '0.5) | debconf-2.0, runit-helper (>= 2.14.0~), systemd | '
                               'systemd-standalone-sysusers | systemd-sysusers, libaudit1 (>= '
                               '1:2.2.1), libc6 (>= 2.38), libcom-err2 (>= 1.43.9), libcrypt1 (>= '
                               '1:4.1.0), libgssapi-krb5-2 (>= 1.17), libkrb5-3 (>= '
                               '1.13~alpha1+dfsg), libpam0g (>= 0.99.7.1), libselinux1 (>= 3.1~), '
                               'libssl3t64 (>= 3.0.0), libwrap0 (>= 7.6-4~), libwtmpdb0 (>= '
                               '0.13.0), zlib1g (>= 1:1.1.4)',
                    'Description': 'secure shell (SSH) server, for secure access from remote '
                                   'machines\n'
                                   ' This is the portable version of OpenSSH, a free '
                                   'implementation of\n'
                                   ' the Secure Shell protocol as specified by the IETF secsh '
                                   'working\n'
                                   ' group.\n'
                                   ' .\n'
                                   ' Ssh (Secure Shell) is a program for logging into a remote '
                                   'machine\n'
                                   ' and for executing commands on a remote machine.\n'
                                   ' It provides secure encrypted communications between two '
                                   'untrusted\n'
                                   ' hosts over an insecure network. X11 connections and arbitrary '
                                   'TCP/IP\n'
                                   ' ports can also be forwarded over the secure channel.\n'
                                   ' It can be used to provide applications with a secure '
                                   'communication\n'
                                   ' channel.\n'
                                   ' .\n'
                                   ' This package provides the sshd server.\n'
                                   ' .\n'
                                   ' In some countries it may be illegal to use any encryption at '
                                   'all\n'
                                   ' without a special permit.\n'
                                   ' .\n'
                                   ' sshd replaces the insecure rshd program, which is obsolete '
                                   'for most\n'
                                   ' purposes.',
                    'Essential': 'no',
                    'Homepage': 'https://www.openssh.com/',
                    'Installed-Size': '3429',
                    'Maintainer': 'Debian OpenSSH Maintainers <debian-ssh@lists.debian.org>',
                    'Multi-Arch': 'foreign',
                    'Pre-Depends': 'init-system-helpers (>= 1.54~)',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'ssh-server',
                    'Recommends': 'default-logind | logind | libpam-systemd, ncurses-term, xauth',
                    'Replaces': 'openssh-client (<< 1:7.9p1-8), ssh, ssh-krb5',
                    'Section': 'net',
                    'Source': 'openssh',
                    'Status': 'install ok installed',
                    'Suggests': 'molly-guard, monkeysphere, ssh-askpass, ufw',
                    'Summary': 'secure shell (SSH) server, for secure access from remote machines',
                    'Version': '1:10.0p1-7+deb13u4'},
 'openssh-sftp-server': {'Architecture': 'amd64',
                         'Breaks': 'openssh-server (<< 1:6.5p1-5)',
                         'Depends': 'openssh-client (= 1:10.0p1-7+deb13u4), libc6 (>= 2.38)',
                         'Description': 'secure shell (SSH) sftp server module, for SFTP access '
                                        'from remote machines\n'
                                        ' This is the portable version of OpenSSH, a free '
                                        'implementation of\n'
                                        ' the Secure Shell protocol as specified by the IETF secsh '
                                        'working\n'
                                        ' group.\n'
                                        ' .\n'
                                        ' Ssh (Secure Shell) is a program for logging into a '
                                        'remote machine\n'
                                        ' and for executing commands on a remote machine.\n'
                                        ' It provides secure encrypted communications between two '
                                        'untrusted\n'
                                        ' hosts over an insecure network. X11 connections and '
                                        'arbitrary TCP/IP\n'
                                        ' ports can also be forwarded over the secure channel.\n'
                                        ' It can be used to provide applications with a secure '
                                        'communication\n'
                                        ' channel.\n'
                                        ' .\n'
                                        ' This package provides the SFTP server module for the SSH '
                                        'server. It\n'
                                        ' is needed if you want to access your SSH server with '
                                        'SFTP. The SFTP\n'
                                        ' server module also works with other SSH daemons like '
                                        'dropbear.\n'
                                        ' .\n'
                                        " OpenSSH's sftp and sftp-server implement revision 3 of "
                                        'the SSH filexfer\n'
                                        ' protocol described in:\n'
                                        ' .\n'
                                        '  '
                                        'http://www.openssh.com/txt/draft-ietf-secsh-filexfer-02.txt\n'
                                        ' .\n'
                                        ' Newer versions of the draft will not be supported, '
                                        'though some features\n'
                                        ' are individually implemented as extensions.',
                         'Essential': 'no',
                         'Homepage': 'https://www.openssh.com/',
                         'Installed-Size': '173',
                         'Maintainer': 'Debian OpenSSH Maintainers <debian-ssh@lists.debian.org>',
                         'Multi-Arch': 'foreign',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Recommends': 'openssh-server | ssh-server',
                         'Replaces': 'openssh-server (<< 1:6.5p1-5)',
                         'Section': 'net',
                         'Source': 'openssh',
                         'Status': 'install ok installed',
                         'Summary': 'secure shell (SSH) sftp server module, for SFTP access from '
                                    'remote machines',
                         'Version': '1:10.0p1-7+deb13u4'},
 'openssl': {'Architecture': 'amd64',
             'Conffiles': ' /etc/ssl/openssl.cnf bfdc30bd205b6ca2c15a46b17721c6f2',
             'Depends': 'libc6 (>= 2.34), libssl3t64 (>= 3.5.0)',
             'Description': 'Secure Sockets Layer toolkit - cryptographic utility\n'
                            " This package is part of the OpenSSL project's implementation of the "
                            'SSL\n'
                            ' and TLS cryptographic protocols for secure communication over the\n'
                            ' Internet.\n'
                            ' .\n'
                            ' It contains the general-purpose command line binary '
                            '/usr/bin/openssl,\n'
                            ' useful for cryptographic operations such as:\n'
                            '  * creating RSA, DH, and DSA key parameters;\n'
                            '  * creating X.509 certificates, CSRs, and CRLs;\n'
                            '  * calculating message digests;\n'
                            '  * encrypting and decrypting with ciphers;\n'
                            '  * testing SSL/TLS clients and servers;\n'
                            '  * handling S/MIME signed or encrypted mail.',
             'Essential': 'no',
             'Homepage': 'https://openssl-library.org',
             'Installed-Size': '2523',
             'Maintainer': 'Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>',
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Section': 'utils',
             'Status': 'install ok installed',
             'Suggests': 'ca-certificates',
             'Summary': 'Secure Sockets Layer toolkit - cryptographic utility',
             'Version': '3.5.9-1~deb13u1'},
 'openssl-provider-legacy': {'Architecture': 'amd64',
                             'Breaks': 'libssl3 (<< 3.3.1-5), libssl3t64 (<< 3.3.1-5)',
                             'Depends': 'libc6 (>= 2.14), libssl3t64 (>= 3.0.3)',
                             'Description': 'Secure Sockets Layer toolkit - cryptographic utility\n'
                                            " This package is part of the OpenSSL project's "
                                            'implementation of the SSL\n'
                                            ' and TLS cryptographic protocols for secure '
                                            'communication over the\n'
                                            ' Internet.\n'
                                            ' .\n'
                                            ' This package contains the legacy provider. The '
                                            'OpenSSL legacy provider\n'
                                            ' supplies OpenSSL implementations of algorithms that '
                                            'have been deemed legacy.\n'
                                            ' Such algorithms have commonly fallen out of use, '
                                            'have been deemed insecure by\n'
                                            ' the cryptography community, or something similar.\n'
                                            ' For details see OSSL_PROVIDER-legacy man page.',
                             'Essential': 'no',
                             'Homepage': 'https://openssl-library.org',
                             'Installed-Size': '430',
                             'Maintainer': 'Debian OpenSSL Team '
                                           '<pkg-openssl-devel@alioth-lists.debian.net>',
                             'Multi-Arch': 'foreign',
                             'Priority': 'optional',
                             'Protected': 'no',
                             'Replaces': 'libssl3 (<< 3.3.1-5), libssl3t64 (<< 3.3.1-5)',
                             'Section': 'utils',
                             'Source': 'openssl',
                             'Status': 'install ok installed',
                             'Summary': 'Secure Sockets Layer toolkit - cryptographic utility',
                             'Version': '3.5.9-1~deb13u1'},
 'passwd': {'Architecture': 'amd64',
            'Conffiles': ' /etc/default/useradd e03965d134c26725cbc51a57969da6c9\n'
                         ' /etc/pam.d/chfn 4d466e00a348ba426130664d795e8afa\n'
                         ' /etc/pam.d/chpasswd 9900720564cb4ee98b7da29e2d183cb2\n'
                         ' /etc/pam.d/chsh a6e9b589e90009334ffd030d819290a6\n'
                         ' /etc/pam.d/newusers 1454e29bfa9f2a10836563e76936cea5\n'
                         ' /etc/pam.d/passwd eaf2ad85b5ccd06cceb19a3e75f40c63',
            'Depends': 'base-passwd (>= 3.6.4), libpam-modules, login.defs, libacl1 (>= 2.2.23), '
                       'libattr1 (>= 1:2.4.44), libaudit1 (>= 1:2.2.1), libbsd0 (>= 0.11.0), libc6 '
                       '(>= 2.38), libcrypt1 (>= 1:4.1.0), libpam0g (>= 0.99.7.1), libselinux1 (>= '
                       '3.1~), libsemanage2 (>= 2.0.32)',
            'Description': 'change and administer password and group data\n'
                           ' This package includes passwd, chsh, chfn, and many other programs to\n'
                           ' maintain password and group data.\n'
                           ' .\n'
                           ' Shadow passwords are supported.  See '
                           '/usr/share/doc/passwd/README.Debian',
            'Essential': 'no',
            'Homepage': 'https://github.com/shadow-maint/shadow',
            'Installed-Size': '4758',
            'Maintainer': 'Shadow package maintainers <pkg-shadow-devel@lists.alioth.debian.org>',
            'Multi-Arch': 'foreign',
            'Priority': 'required',
            'Protected': 'no',
            'Recommends': 'sensible-utils',
            'Replaces': 'login (<< 1:4.16.0-2~)',
            'Section': 'admin',
            'Source': 'shadow',
            'Status': 'install ok installed',
            'Summary': 'change and administer password and group data',
            'Version': '1:4.17.4-2'},
 'pci.ids': {'Architecture': 'all',
             'Breaks': 'pciutils (<< 1:3.6.2-4~)',
             'Description': 'PCI ID Repository\n'
                            ' This package contains the pci.ids file, a public repository of all '
                            'known\n'
                            " ID's used in PCI devices: ID's of vendors, devices, subsystems and "
                            'device\n'
                            ' classes. It is used in various programs to display full '
                            'human-readable\n'
                            ' names instead of cryptic numeric codes.',
             'Essential': 'no',
             'Homepage': 'https://pci-ids.ucw.cz/',
             'Installed-Size': '1509',
             'Maintainer': 'Guillem Jover <guillem@debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Replaces': 'pciutils (<< 1:3.6.2-4~)',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Summary': 'PCI ID Repository',
             'Version': '0.0~2025.06.09-1'},
 'pciutils': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.34), libkmod2 (>= 5~), libpci3 (= 1:3.13.0-2)',
              'Description': 'PCI utilities\n'
                             ' This package contains various utilities for inspecting and setting '
                             'of\n'
                             ' devices connected to the PCI bus.',
              'Essential': 'no',
              'Homepage': 'https://mj.ucw.cz/sw/pciutils/',
              'Installed-Size': '266',
              'Maintainer': 'Guillem Jover <guillem@debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'standard',
              'Protected': 'no',
              'Section': 'admin',
              'Status': 'install ok installed',
              'Suggests': 'bzip2, wget | curl | lynx',
              'Summary': 'PCI utilities',
              'Version': '1:3.13.0-2'},
 'perl': {'Architecture': 'amd64',
          'Breaks': 'apt-show-versions (<< 0.22.10), libdist-inkt-perl (<< 0.024-5), '
                    'libmarc-charset-perl (<< 1.35-3), libperl-dev (<< 5.24.0~), perl-doc (<< '
                    '5.40.1-1), perl-modules-5.22, perl-modules-5.24, perl-modules-5.26 (<< '
                    '5.26.2-5)',
          'Conffiles': ' /etc/perl/Net/libnet.cfg fb2946cae573b8ed3d654a180d458733',
          'Conflicts': 'libjson-pp-perl (<< 2.27200-2)',
          'Depends': 'perl-base (= 5.40.1-6+deb13u1), perl-modules-5.40 (>= 5.40.1-6+deb13u1), '
                     'libperl5.40 (= 5.40.1-6+deb13u1)',
          'Description': "Larry Wall's Practical Extraction and Report Language\n"
                         ' Perl is a highly capable, feature-rich programming language with over\n'
                         ' 20 years of development. Perl 5 runs on over 100 platforms from\n'
                         ' portables to mainframes. Perl is suitable for both rapid prototyping\n'
                         ' and large scale development projects.\n'
                         ' .\n'
                         ' Perl 5 supports many programming styles, including procedural,\n'
                         ' functional, and object-oriented. In addition to this, it is supported\n'
                         ' by an ever-growing collection of reusable modules which accelerate\n'
                         ' development. Some of these modules include Web frameworks, database\n'
                         ' integration, networking protocols, and encryption. Perl provides\n'
                         ' interfaces to C and C++ for custom extension development.',
          'Essential': 'no',
          'Homepage': 'https://dev.perl.org/perl5/',
          'Installed-Size': '841',
          'Maintainer': 'Niko Tyni <ntyni@debian.org>',
          'Multi-Arch': 'allowed',
          'Priority': 'standard',
          'Protected': 'no',
          'Provides': 'libansicolor-perl (= 5.01), libarchive-tar-perl (= 3.02.001), '
                      'libattribute-handlers-perl (= 1.03), libautodie-perl (= 2.37), '
                      'libcompress-raw-bzip2-perl (= 2.212), libcompress-raw-zlib-perl (= 2.212), '
                      'libcompress-zlib-perl (= 2.212), libcpan-meta-perl (= 2.150010), '
                      'libcpan-meta-requirements-perl (= 2.143), libcpan-meta-yaml-perl (= 0.018), '
                      'libdigest-md5-perl (= 2.58.01), libdigest-perl (= 1.20), libdigest-sha-perl '
                      '(= 6.04), libencode-perl (= 3.21), libexperimental-perl (= 0.032), '
                      'libextutils-cbuilder-perl (= 0.280240), libextutils-command-perl (= 7.70), '
                      'libextutils-install-perl (= 2.22), libextutils-parsexs-perl (= 3.510000), '
                      'libfile-spec-perl (= 3.9100), libhttp-tiny-perl (= 0.088), '
                      'libi18n-langtags-perl (= 0.45), libio-compress-base-perl (= 2.212), '
                      'libio-compress-bzip2-perl (= 2.212), libio-compress-perl (= 2.212), '
                      'libio-compress-zlib-perl (= 2.212), libio-zlib-perl (= 1.15), '
                      'libjson-pp-perl (= 4.16000), liblocale-maketext-perl (= 1.33), '
                      'liblocale-maketext-simple-perl (= 0.21.01), libmath-bigint-perl (= '
                      '2.003002), libmath-complex-perl (= 1.6200), libmime-base64-perl (= '
                      '3.16.01), libmodule-corelist-perl (= 5.20250118.40), '
                      'libmodule-load-conditional-perl (= 0.74), libmodule-load-perl (= 0.36), '
                      'libmodule-metadata-perl (= 1.000038), libnet-perl (= 1:3.15), '
                      'libnet-ping-perl (= 2.76), libparams-check-perl (= 0.38), libparent-perl (= '
                      '0.241), libparse-cpan-meta-perl (= 2.150010), libperl-ostype-perl (= '
                      '1.010), libpod-escapes-perl (= 1.07), libpod-simple-perl (= 3.45), '
                      'libstorable-perl (= 3.32), libsys-syslog-perl (= 0.36), libterm-table-perl '
                      '(= 0.018), libtest-harness-perl (= 3.48), libtest-simple-perl (= 1.302199), '
                      'libtest-tester-perl (= 1.302199), libtest-use-ok-perl (= 1.302199), '
                      'libtext-balanced-perl (= 2.06), libthread-queue-perl (= 3.14), '
                      'libthreads-perl (= 2.40), libthreads-shared-perl (= 1.69), '
                      'libtime-hires-perl (= 1.9777), libtime-local-perl (= 1.3500), '
                      'libtime-piece-perl (= 1.3401.01), libunicode-collate-perl (= 1.31), '
                      'libversion-perl (= 1:0.9930), libversion-requirements-perl, podlators-perl '
                      '(= 5.01.02)',
          'Recommends': 'netbase',
          'Replaces': 'perl-base (<< 5.36.0-2), perl-modules (<< 5.22.0~)',
          'Section': 'perl',
          'Status': 'install ok installed',
          'Suggests': 'perl-doc, libterm-readline-gnu-perl | libterm-readline-perl-perl, make, '
                      'libtap-harness-archive-perl',
          'Summary': "Larry Wall's Practical Extraction and Report Language",
          'Version': '5.40.1-6+deb13u1'},
 'perl-base': {'Architecture': 'amd64',
               'Breaks': 'amanda-common (<< 1:3.3.9-2), backuppc (<< 4.4.0-7~), bucardo (<< '
                         '5.5.0-1.1), debconf (<< 1.5.61), dh-haskell (<< 0.3), duck (<< 0.14.1), '
                         'intltool (<< 0.51.0-4), kio-perldoc (<< 20.04.1-1), latexml (<< '
                         '0.8.4-2), libdevel-mat-dumper-perl (<< 0.42-3), libencode-arabic-perl '
                         '(<< 14.2-2), libexception-class-perl (<< 1.42), libfile-path-perl (<< '
                         '2.18), libfile-spec-perl (<< 3.9100), libfile-temp-perl (<< 0.2311), '
                         'libgnupg-interface-perl (<< 1.02-4), libio-socket-ip-perl (<< 0.42), '
                         'liblexical-failure-perl (<< 0.001000), libmp3-tag-perl (<< 1.13-1.2), '
                         'libnumber-format-perl (<< 1.76), libsbuild-perl (<< 0.67.0-1), '
                         'libscalar-list-utils-perl (<< 1:1.63), libsocket-perl (<< 2.038), '
                         'libur-perl (<< 0.470+ds-3), libxsloader-perl (<< 0.32), mailagent (<< '
                         '1:3.1-81-2), perl (<< 5.40.1~), perl-modules (<< 5.40.1~), pod2pdf (<< '
                         '0.42-5.1), slic3r (<< 1.2.9+dfsg-6.1), slic3r-prusa (<< '
                         '1.37.0+dfsg-1.1), texinfo (<< 6.1.0.dfsg.1-8)',
               'Conflicts': 'defoma (<< 0.11.12), doc-base (<< 0.10.3), mono-gac (<< 2.10.8.1-3), '
                            'safe-rm (<< 0.8), update-inetd (<< 4.41)',
               'Description': 'minimal Perl system\n'
                              ' Perl is a scripting language used in many system scripts and '
                              'utilities.\n'
                              ' .\n'
                              ' This package provides a Perl interpreter and the small subset of '
                              'the\n'
                              ' standard run-time library required to perform basic tasks. For a '
                              'full\n'
                              ' Perl installation, install "perl" (and its dependencies, '
                              '"perl-modules-5.40"\n'
                              ' and "perl-doc").',
               'Essential': 'yes',
               'Homepage': 'https://dev.perl.org/perl5/',
               'Installed-Size': '7815',
               'Maintainer': 'Niko Tyni <ntyni@debian.org>',
               'Multi-Arch': 'no',
               'Pre-Depends': 'libc6 (>= 2.38), libcrypt1 (>= 1:4.1.0)',
               'Priority': 'required',
               'Protected': 'no',
               'Provides': 'libfile-path-perl (= 2.18), libfile-temp-perl (= 0.2311), '
                           'libio-socket-ip-perl (= 0.42), libscalar-list-utils-perl (= 1:1.63), '
                           'libsocket-perl (= 2.038), libxsloader-perl (= 0.32), perlapi-5.40.0, '
                           'perlapi-5.40.1',
               'Replaces': 'libfile-path-perl (<< 2.18), libfile-temp-perl (<< 0.2311), '
                           'libio-socket-ip-perl (<< 0.42), libscalar-list-utils-perl (<< 1:1.63), '
                           'libsocket-perl (<< 2.038), libxsloader-perl (<< 0.32), perl (<< '
                           '5.10.1-12), perl-modules (<< 5.20.1-3)',
               'Section': 'perl',
               'Source': 'perl',
               'Status': 'install ok installed',
               'Suggests': 'perl, sensible-utils',
               'Summary': 'minimal Perl system',
               'Version': '5.40.1-6+deb13u1'},
 'perl-modules-5.40': {'Architecture': 'all',
                       'Breaks': 'libansicolor-perl (<< 5.01), libarchive-tar-perl (<< 3.02.001), '
                                 'libattribute-handlers-perl (<< 1.03), libautodie-perl (<< 2.37), '
                                 'libcpan-meta-perl (<< 2.150010), libcpan-meta-requirements-perl '
                                 '(<< 2.143), libcpan-meta-yaml-perl (<< 0.018), libdigest-perl '
                                 '(<< 1.20), libexperimental-perl (<< 0.032), '
                                 'libextutils-cbuilder-perl (<< 0.280240), '
                                 'libextutils-command-perl (<< 7.70), libextutils-install-perl (<< '
                                 '2.22), libextutils-parsexs-perl (<< 3.510000), libfile-spec-perl '
                                 '(<< 3.9100), libhttp-tiny-perl (<< 0.088), libi18n-langtags-perl '
                                 '(<< 0.45), libio-zlib-perl (<< 1.15), libjson-pp-perl (<< '
                                 '4.16000), liblocale-maketext-perl (<< 1.33), '
                                 'liblocale-maketext-simple-perl (<< 0.21.01), libmath-bigint-perl '
                                 '(<< 2.003002), libmath-complex-perl (<< 1.6200), '
                                 'libmodule-corelist-perl (<< 5.20250118.40), '
                                 'libmodule-load-conditional-perl (<< 0.74), libmodule-load-perl '
                                 '(<< 0.36), libmodule-metadata-perl (<< 1.000038), libnet-perl '
                                 '(<< 1:3.15), libnet-ping-perl (<< 2.76), libparams-check-perl '
                                 '(<< 0.38), libparent-perl (<< 0.241), libparse-cpan-meta-perl '
                                 '(<< 2.150010), libperl-ostype-perl (<< 1.010), '
                                 'libpod-escapes-perl (<< 1.07), libpod-simple-perl (<< 3.45), '
                                 'libterm-table-perl (<< 0.018), libtest-harness-perl (<< 3.48), '
                                 'libtest-simple-perl (<< 1.302199), libtest-tester-perl (<< '
                                 '1.302199), libtest-use-ok-perl (<< 1.302199), '
                                 'libtest2-suite-perl (<< 0.000162), libtext-balanced-perl (<< '
                                 '2.06), libthread-queue-perl (<< 3.14), libtime-local-perl (<< '
                                 '1.3500), libunicode-collate-perl (<< 1.31), libversion-perl (<< '
                                 '1:0.9930), maildirsync (<< 1.2-2.1), perl (<< 5.40.1~), '
                                 'podlators-perl (<< 5.01.02)',
                       'Conflicts': 'perl-modules (<< 5.22.0~)',
                       'Depends': 'perl-base (>= 5.40.1-1)',
                       'Description': 'Core Perl modules\n'
                                      ' Architecture independent Perl modules.  These modules are '
                                      'part of Perl and\n'
                                      " required if the `perl' package is installed.\n"
                                      ' .\n'
                                      ' Note that this package only exists to save archive space '
                                      'and should be\n'
                                      " considered an internal implementation detail of the `perl' "
                                      'package.\n'
                                      " Other packages should not depend on `perl-modules-5.40' "
                                      'directly, they\n'
                                      " should use `perl' (which depends on `perl-modules-5.40') "
                                      'instead.',
                       'Essential': 'no',
                       'Homepage': 'https://dev.perl.org/perl5/',
                       'Installed-Size': '19993',
                       'Maintainer': 'Niko Tyni <ntyni@debian.org>',
                       'Multi-Arch': 'foreign',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Provides': 'perl-modules',
                       'Recommends': 'perl (>= 5.40.1-1)',
                       'Replaces': 'libansicolor-perl (<< 5.01), libarchive-tar-perl (<< '
                                   '3.02.001), libattribute-handlers-perl (<< 1.03), '
                                   'libautodie-perl (<< 2.37), libcpan-meta-perl (<< 2.150010), '
                                   'libcpan-meta-requirements-perl (<< 2.143), '
                                   'libcpan-meta-yaml-perl (<< 0.018), libdigest-perl (<< 1.20), '
                                   'libexperimental-perl (<< 0.032), libextutils-cbuilder-perl (<< '
                                   '0.280240), libextutils-command-perl (<< 7.70), '
                                   'libextutils-install-perl (<< 2.22), libextutils-parsexs-perl '
                                   '(<< 3.510000), libfile-spec-perl (<< 3.9100), '
                                   'libhttp-tiny-perl (<< 0.088), libi18n-langtags-perl (<< 0.45), '
                                   'libio-zlib-perl (<< 1.15), libjson-pp-perl (<< 4.16000), '
                                   'liblocale-maketext-perl (<< 1.33), '
                                   'liblocale-maketext-simple-perl (<< 0.21.01), '
                                   'libmath-bigint-perl (<< 2.003002), libmath-complex-perl (<< '
                                   '1.6200), libmodule-corelist-perl (<< 5.20250118.40), '
                                   'libmodule-load-conditional-perl (<< 0.74), libmodule-load-perl '
                                   '(<< 0.36), libmodule-metadata-perl (<< 1.000038), libnet-perl '
                                   '(<< 1:3.15), libnet-ping-perl (<< 2.76), libparams-check-perl '
                                   '(<< 0.38), libparent-perl (<< 0.241), libparse-cpan-meta-perl '
                                   '(<< 2.150010), libperl-ostype-perl (<< 1.010), '
                                   'libpod-escapes-perl (<< 1.07), libpod-simple-perl (<< 3.45), '
                                   'libterm-table-perl (<< 0.018), libtest-harness-perl (<< 3.48), '
                                   'libtest-simple-perl (<< 1.302199), libtest-tester-perl (<< '
                                   '1.302199), libtest-use-ok-perl (<< 1.302199), '
                                   'libtest2-suite-perl (<< 0.000162), libtext-balanced-perl (<< '
                                   '2.06), libthread-queue-perl (<< 3.14), libtime-local-perl (<< '
                                   '1.3500), libunicode-collate-perl (<< 1.31), libversion-perl '
                                   '(<< 1:0.9930), perl-base (<< 5.22.0~), perl-modules, '
                                   'podlators-perl (<< 5.01.02)',
                       'Section': 'libs',
                       'Source': 'perl',
                       'Status': 'install ok installed',
                       'Summary': 'Core Perl modules',
                       'Version': '5.40.1-6+deb13u1'},
 'php-common': {'Architecture': 'all',
                'Breaks': 'php-amqp (<< 2.1.2-5~), php-apcu (<< 5.1.24-1~), php-ast (<< 1.1.2-3~), '
                          'php-ds (<< 1.5.0-5~), php-excimer (<< 1.2.3-1~), php-gearman (<< '
                          '2.1.2-4~), php-gmagick (<< 2.0.6~rc1++-5~), php-gnupg (<< 1.5.1-6~), '
                          'php-igbinary (<< 3.2.16-4~), php-imagick (<< 3.7.0-12~), php-imap (<< '
                          '3:1.0.3-1), php-libvirt-php (<< 0.5.8-7~), php-mailparse (<< 3.1.8-1~), '
                          'php-maxminddb (<< 1.12.0-1~), php-mcrypt (<< 3:1.0.7-5~), php-memcache '
                          '(<< 8.2-5~), php-memcached (<< 3.3.0-3~), php-mongodb (<< 1.20.1-1~), '
                          'php-msgpack (<< 1:3.0.0-1~), php-oauth (<< 2.0.9-1~), php-pcov (<< '
                          '1.0.11-9~), php-pecl-http (<< 4.2.6-3~), php-pq (<< 2.2.3-5~), php-ps '
                          '(<< 1.4.4++-4~), php-pspell (<< 3:1.0.1-3~), php-psr (<< 1.2.0-9~), '
                          'php-raphf (<< 2.0.1++-4~), php-redis (<< 6.1.0-3~), php-rrd (<< '
                          '2.0.3++-5~), php-smbclient (<< 1.1.2-3~), php-solr (<< 2.7.0-4~), '
                          'php-ssh2 (<< 1.4.1-4~), php-stomp (<< 2.0.3-5~), php-uopz (<< '
                          '7.1.1++-4~), php-uploadprogress (<< 2.0.2++-4~), php-uuid (<< '
                          '1.2.1-2~), php-xdebug (<< 3.4.0-2~), php-xmlrpc (<< 3:1.0.0~rc3-10~), '
                          'php-yac (<< 2.3.1++-4~), php-yaml (<< 2.2.4-1~), php-zmq (<< '
                          '1.1.3-30~), php-zstd (<< 0.14.0-1~), php5.6-common, php7.0-common, '
                          'php7.1-common, php7.2-common, php7.3-common, php7.4-common, '
                          'php8.0-common, php8.1-common, php8.2-common, php8.3-common',
                'Conffiles': ' /etc/cron.d/php e6fa2d74078ac0ac6fd730decf3b3736',
                'Depends': 'psmisc (>= 22.15-1~)',
                'Description': 'Common files for PHP packages\n'
                               ' This package contains common utilities shared among all packaged '
                               'PHP\n'
                               ' versions.\n'
                               ' .\n'
                               ' PHP (recursive acronym for PHP: Hypertext Preprocessor) is a '
                               'widely-used\n'
                               ' open source general-purpose scripting language that is especially '
                               'suited\n'
                               ' for web development and can be embedded into HTML.',
                'Essential': 'no',
                'Installed-Size': '69',
                'Maintainer': 'Debian PHP Maintainers <team+pkg-php@tracker.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'optional',
                'Protected': 'no',
                'Section': 'php',
                'Source': 'php-defaults (96)',
                'Status': 'install ok installed',
                'Summary': 'Common files for PHP packages',
                'Version': '2:96'},
 'php8.4-cli': {'Architecture': 'amd64',
                'Depends': 'libedit2 (>= 2.11-20080614-4), media-types | mime-support, '
                           'php8.4-common (= 8.4.28-1~deb13u1), php8.4-opcache, php8.4-readline, '
                           'tzdata, ucf, libargon2-1 (>= 0~20171227), libc6 (>= 2.38), '
                           'libpcre2-8-0 (>= 10.32), libsodium23 (>= 1.0.18), libssl3t64 (>= '
                           '3.0.0), libxml2 (>= 2.9.4), zlib1g (>= 1:1.1.4)',
                'Description': 'command-line interpreter for the PHP scripting language\n'
                               ' This package provides the /usr/bin/php8.4 command interpreter, '
                               'useful for\n'
                               ' testing PHP scripts from a shell or performing general shell '
                               'scripting tasks.\n'
                               ' .\n'
                               ' The following extensions are built in: Core date filter hash json '
                               'libxml\n'
                               ' openssl pcntl pcre random Reflection session sodium SPL standard '
                               'zlib.\n'
                               ' .\n'
                               ' PHP (recursive acronym for PHP: Hypertext Preprocessor) is a '
                               'widely-used\n'
                               ' open source general-purpose scripting language that is especially '
                               'suited\n'
                               ' for web development and can be embedded into HTML.',
                'Essential': 'no',
                'Homepage': 'http://www.php.net/',
                'Installed-Size': '6056',
                'Maintainer': 'Debian PHP Maintainers <team+pkg-php@tracker.debian.org>',
                'Multi-Arch': 'no',
                'Priority': 'optional',
                'Protected': 'no',
                'Provides': 'php-cli, php-json, php8.4-json, phpapi-20240924',
                'Section': 'php',
                'Source': 'php8.4',
                'Status': 'install ok installed',
                'Suggests': 'php-pear',
                'Summary': 'command-line interpreter for the PHP scripting language',
                'Version': '8.4.28-1~deb13u1'},
 'php8.4-common': {'Architecture': 'amd64',
                   'Breaks': 'gforge-common (<< 6), php7.0-curl (<< 7.0.33-1~), php7.2-sodium (<< '
                             '7.2.12~)',
                   'Depends': 'php-common (>= 2:95~), ucf, libc6 (>= 2.38), libffi8 (>= 3.4), '
                              'libssl3t64 (>= 3.0.0)',
                   'Description': 'documentation, examples and common module for PHP\n'
                                  ' This package provides the documentation, examples and common '
                                  'module(s) for PHP.\n'
                                  ' .\n'
                                  ' PHP (recursive acronym for PHP: Hypertext Preprocessor) is a '
                                  'widely-used\n'
                                  ' open source general-purpose scripting language that is '
                                  'especially suited\n'
                                  ' for web development and can be embedded into HTML.',
                   'Essential': 'no',
                   'Homepage': 'http://www.php.net/',
                   'Installed-Size': '10002',
                   'Maintainer': 'Debian PHP Maintainers <team+pkg-php@tracker.debian.org>',
                   'Multi-Arch': 'no',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Provides': 'php-calendar, php-ctype, php-exif, php-ffi, php-fileinfo, php-ftp, '
                               'php-iconv, php-pdo, php-phar, php-posix, php-shmop, php-sockets, '
                               'php-sysvmsg, php-sysvsem, php-sysvshm, php-tokenizer, '
                               'php8.4-calendar, php8.4-ctype, php8.4-exif, php8.4-ffi, '
                               'php8.4-fileinfo, php8.4-ftp, php8.4-gettext, php8.4-iconv, '
                               'php8.4-pdo, php8.4-phar, php8.4-posix, php8.4-shmop, '
                               'php8.4-sockets, php8.4-sysvmsg, php8.4-sysvsem, php8.4-sysvshm, '
                               'php8.4-tokenizer',
                   'Section': 'php',
                   'Source': 'php8.4',
                   'Status': 'install ok installed',
                   'Summary': 'documentation, examples and common module for PHP',
                   'Version': '8.4.28-1~deb13u1'},
 'php8.4-fpm': {'Architecture': 'amd64',
                'Conffiles': ' /etc/apache2/conf-available/php8.4-fpm.conf '
                             '8a94ee14f103f01d1f3785bcd900f73a\n'
                             ' /etc/init.d/php8.4-fpm c2165066d4c404b912c3bb507f116daa\n'
                             ' /etc/logrotate.d/php8.4-fpm 826e030dab902c74efe52b7d96d339c4\n'
                             ' /etc/php/8.4/fpm/php-fpm.conf d2c8ebdf790f2cba12d04ff98958e4ed\n'
                             ' /etc/php/8.4/fpm/pool.d/www.conf 826727a2d9844af7a1b3499b8c89baa1',
                'Depends': 'media-types | mime-support, php8.4-cli, php8.4-common (= '
                           '8.4.28-1~deb13u1), php8.4-opcache, procps, systemd | systemd-tmpfiles, '
                           'tzdata, ucf, libacl1 (>= 2.2.23), libapparmor1 (>= '
                           '2.7.0~beta1+bzr1772), libargon2-1 (>= 0~20171227), libc6 (>= 2.38), '
                           'libpcre2-8-0 (>= 10.32), libsodium23 (>= 1.0.18), libssl3t64 (>= '
                           '3.0.0), libsystemd0, libxml2 (>= 2.9.4), zlib1g (>= 1:1.1.4)',
                'Description': 'server-side, HTML-embedded scripting language (FPM-CGI binary)\n'
                               ' This package provides the Fast Process Manager interpreter that '
                               'runs\n'
                               ' as a daemon and receives Fast/CGI requests.  Note that MOST '
                               'Apache users\n'
                               ' probably want the libapache2-mod-php8.4 package.\n'
                               ' .\n'
                               ' The following extensions are built in: Core date filter hash json '
                               'libxml\n'
                               ' openssl pcre random Reflection session sodium SPL standard zlib.\n'
                               ' .\n'
                               ' PHP (recursive acronym for PHP: Hypertext Preprocessor) is a '
                               'widely-used\n'
                               ' open source general-purpose scripting language that is especially '
                               'suited\n'
                               ' for web development and can be embedded into HTML.',
                'Essential': 'no',
                'Homepage': 'http://www.php.net/',
                'Installed-Size': '6079',
                'Maintainer': 'Debian PHP Maintainers <team+pkg-php@tracker.debian.org>',
                'Multi-Arch': 'no',
                'Priority': 'optional',
                'Protected': 'no',
                'Provides': 'php-fpm, php-json, php8.4-json, phpapi-20240924',
                'Section': 'php',
                'Source': 'php8.4',
                'Status': 'install ok installed',
                'Suggests': 'php-pear',
                'Summary': 'server-side, HTML-embedded scripting language (FPM-CGI binary)',
                'Version': '8.4.28-1~deb13u1'},
 'php8.4-opcache': {'Architecture': 'amd64',
                    'Depends': 'php-common (>= 2:95~), ucf, php8.4-common (= 8.4.28-1~deb13u1), '
                               'libc6 (>= 2.38), libgcc-s1 (>= 3.3)',
                    'Description': 'Zend OpCache module for PHP\n'
                                   ' This package provides the Zend OpCache module(s) for PHP.\n'
                                   ' .\n'
                                   ' PHP (recursive acronym for PHP: Hypertext Preprocessor) is a '
                                   'widely-used\n'
                                   ' open source general-purpose scripting language that is '
                                   'especially suited\n'
                                   ' for web development and can be embedded into HTML.',
                    'Essential': 'no',
                    'Homepage': 'http://www.php.net/',
                    'Installed-Size': '1262',
                    'Maintainer': 'Debian PHP Maintainers <team+pkg-php@tracker.debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Provides': 'php-opcache',
                    'Section': 'php',
                    'Source': 'php8.4',
                    'Status': 'install ok installed',
                    'Summary': 'Zend OpCache module for PHP',
                    'Version': '8.4.28-1~deb13u1'},
 'php8.4-readline': {'Architecture': 'amd64',
                     'Depends': 'php-common (>= 2:95~), ucf, php8.4-common (= 8.4.28-1~deb13u1), '
                                'libc6 (>= 2.34), libedit2 (>= 3.1-20230828-1)',
                     'Description': 'readline module for PHP\n'
                                    ' This package provides the readline module(s) for PHP.\n'
                                    ' .\n'
                                    ' PHP (recursive acronym for PHP: Hypertext Preprocessor) is a '
                                    'widely-used\n'
                                    ' open source general-purpose scripting language that is '
                                    'especially suited\n'
                                    ' for web development and can be embedded into HTML.',
                     'Essential': 'no',
                     'Homepage': 'http://www.php.net/',
                     'Installed-Size': '68',
                     'Maintainer': 'Debian PHP Maintainers <team+pkg-php@tracker.debian.org>',
                     'Multi-Arch': 'no',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Provides': 'php-readline',
                     'Section': 'php',
                     'Source': 'php8.4',
                     'Status': 'install ok installed',
                     'Summary': 'readline module for PHP',
                     'Version': '8.4.28-1~deb13u1'},
 'polkitd': {'Architecture': 'amd64',
             'Breaks': 'policykit-1 (<< 0.120-4~), polkitd-javascript (<< 121+compat0.1-3~)',
             'Depends': 'adduser | systemd-sysusers, default-dbus-system-bus | dbus-system-bus, '
                        'default-logind | logind, xml-core (>= 0.14), libc6 (>= 2.38), '
                        'libduktape207 (>= 2.0.3), libexpat1 (>= 2.0.1), libglib2.0-0t64 (>= '
                        '2.80.0), libpam0g (>= 0.99.7.1), libpolkit-agent-1-0 (= 126-2), '
                        'libpolkit-gobject-1-0 (= 126-2), libsystemd0 (>= 253)',
             'Description': 'framework for managing administrative policies and privileges\n'
                            ' polkit is an application-level toolkit for defining and handling the '
                            'policy\n'
                            ' that allows unprivileged processes to speak to privileged '
                            'processes.\n'
                            ' It was previously named PolicyKit.\n'
                            ' .\n'
                            ' It is a framework for centralizing the decision making process with '
                            'respect to\n'
                            ' granting access to privileged operations for unprivileged (desktop)\n'
                            ' applications.\n'
                            ' .\n'
                            ' In a typical use of polkit, an unprivileged application such as '
                            'gnome-disks\n'
                            ' sends requests via D-Bus or other inter-process communication '
                            'mechanisms\n'
                            ' to a privileged system service such as udisks, which asks polkitd '
                            'for\n'
                            ' permission to process those requests. This allows the application to '
                            'carry\n'
                            ' out privileged tasks without making use of setuid, which avoids '
                            'several\n'
                            ' common sources of security vulnerabilities.\n'
                            ' .\n'
                            ' This package provides the polkitd D-Bus service and supporting '
                            'programs.\n'
                            ' The pkexec program is not included, and can be found in the pkexec '
                            'package.',
             'Essential': 'no',
             'Homepage': 'https://github.com/polkit-org/polkit/',
             'Installed-Size': '513',
             'Maintainer': 'Utopia Maintenance Team '
                           '<pkg-utopia-maintainers@lists.alioth.debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Replaces': 'policykit-1 (<< 0.120-4~), polkitd-javascript (<< 121+compat0.1-3~)',
             'Section': 'admin',
             'Source': 'policykit-1',
             'Status': 'install ok installed',
             'Summary': 'framework for managing administrative policies and privileges',
             'Version': '126-2'},
 'procps': {'Architecture': 'amd64',
            'Breaks': 'manpages-de (<< 4.9.1-2), manpages-fr (<< 4.9.1-2), manpages-fr-extra (<< '
                      '20151231+nmu1), manpages-pl (<< 1:4.9.1-2)',
            'Conffiles': ' /etc/sysctl.conf newconffile remove-on-upgrade\n'
                         ' /etc/init.d/procps f9903aa0d9f2f10714269befb4cdba8f\n'
                         ' /etc/sysctl.d/README.sysctl 93eda3f215e9d29316f5597cb4551082',
            'Depends': 'libc6 (>= 2.38), libncursesw6 (>= 6), libproc2-0 (>= 2:4.0.4), libsystemd0 '
                       '(>= 254), libtinfo6 (>= 6), init-system-helpers (>= 1.29~)',
            'Description': '/proc file system utilities\n'
                           ' This package provides command line and full screen utilities for '
                           'browsing\n'
                           ' procfs, a "pseudo" file system dynamically generated by the kernel '
                           'to\n'
                           ' provide information about the status of entries in its process table\n'
                           ' (such as whether the process is running, stopped, or a "zombie").\n'
                           ' .\n'
                           ' It contains free, kill, pkill, pgrep, pmap, ps, pwdx, skill, '
                           'slabtop,\n'
                           ' snice, sysctl, tload, top, uptime, vmstat, w, and watch.',
            'Essential': 'no',
            'Homepage': 'https://gitlab.com/procps-ng/procps',
            'Installed-Size': '2395',
            'Maintainer': 'Craig Small <csmall@debian.org>',
            'Multi-Arch': 'foreign',
            'Priority': 'important',
            'Protected': 'no',
            'Provides': 'watch',
            'Recommends': 'psmisc, linux-sysctl-defaults',
            'Replaces': 'manpages-de (<< 4.9.1-2), manpages-fr (<< 4.9.1-2), manpages-fr-extra (<< '
                        '20151231+nmu1), manpages-pl (<< 1:4.9.1-2)',
            'Section': 'admin',
            'Status': 'install ok installed',
            'Summary': '/proc file system utilities',
            'Version': '2:4.0.4-9'},
 'psmisc': {'Architecture': 'amd64',
            'Breaks': 'manpages-de (<< 4.9.1-1)',
            'Depends': 'libc6 (>= 2.38), libtinfo6 (>= 6)',
            'Description': 'utilities that use the proc file system\n'
                           ' This package contains miscellaneous utilities that use the proc FS:\n'
                           ' .\n'
                           '  - fuser: identifies processes that are using files or sockets.\n'
                           '  - killall: kills processes by name (e.g. "killall -HUP named").\n'
                           '  - peekfd: shows the data traveling over a file descriptor.\n'
                           '  - pstree: shows currently running processes as a tree.\n'
                           '  - prtstat: print the contents of /proc/<pid>/stat',
            'Essential': 'no',
            'Homepage': 'http://psmisc.sf.net/',
            'Installed-Size': '950',
            'Maintainer': 'Craig Small <csmall@debian.org>',
            'Multi-Arch': 'foreign',
            'Priority': 'optional',
            'Protected': 'no',
            'Replaces': 'manpages-de (<< 4.9.1-1)',
            'Section': 'admin',
            'Status': 'install ok installed',
            'Summary': 'utilities that use the proc file system',
            'Version': '23.7-2'},
 'python-apt-common': {'Architecture': 'all',
                       'Breaks': 'python-apt (<< 0.7.98+nmu1)',
                       'Description': 'Python interface to libapt-pkg (locales)\n'
                                      ' The apt_pkg Python interface will provide full access to '
                                      'the internal\n'
                                      ' libapt-pkg structures allowing Python programs to easily '
                                      'perform a\n'
                                      ' variety of functions.\n'
                                      ' .\n'
                                      ' This package contains locales.',
                       'Essential': 'no',
                       'Installed-Size': '532',
                       'Maintainer': 'APT Development Team <deity@lists.debian.org>',
                       'Multi-Arch': 'foreign',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Replaces': 'python-apt (<< 0.7.98+nmu1)',
                       'Section': 'python',
                       'Source': 'python-apt',
                       'Status': 'install ok installed',
                       'Summary': 'Python interface to libapt-pkg (locales)',
                       'Version': '3.0.0'},
 'python3': {'Architecture': 'amd64',
             'Conflicts': 'python3-distutils',
             'Depends': 'python3.13 (>= 3.13.5-1~), libpython3-stdlib (= 3.13.5-1)',
             'Description': 'interactive high-level object-oriented language (default python3 '
                            'version)\n'
                            ' Python, the high-level, interactive object oriented language,\n'
                            ' includes an extensive class library with lots of goodies for\n'
                            ' network programming, system administration, sounds and graphics.\n'
                            ' .\n'
                            " This package is a dependency package, which depends on Debian's "
                            'default\n'
                            ' Python 3 version (currently v3.13).',
             'Essential': 'no',
             'Homepage': 'https://www.python.org/',
             'Installed-Size': '83',
             'Maintainer': 'Matthias Klose <doko@debian.org>',
             'Multi-Arch': 'allowed',
             'Pre-Depends': 'python3-minimal (= 3.13.5-1)',
             'Priority': 'optional',
             'Protected': 'no',
             'Provides': 'python3-profiler, python3-supported-max (= 3.13), python3-supported-min '
                         '(= 3.13)',
             'Replaces': 'python3-minimal (<< 3.1.2-2)',
             'Section': 'python',
             'Source': 'python3-defaults',
             'Status': 'install ok installed',
             'Suggests': 'python3-doc (>= 3.13.5-1), python3-tk (>= 3.13.5-1~), python3-venv (>= '
                         '3.13.5-1)',
             'Summary': 'interactive high-level object-oriented language (default python3 version)',
             'Version': '3.13.5-1'},
 'python3-apt': {'Architecture': 'amd64',
                 'Breaks': 'apt-xapian-index (<< 0.51~), kthresher (<= 1.4.0-1), python-apt (<< '
                           '0.7.98+nmu1)',
                 'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, libapt-pkg7.0 (>= '
                            '2.9.27+exp1), libc6 (>= 2.33), libgcc-s1 (>= 3.0), libstdc++6 (>= '
                            '13.1), python-apt-common, distro-info-data',
                 'Description': 'Python 3 interface to libapt-pkg\n'
                                ' The apt_pkg Python 3 interface will provide full access to the '
                                'internal\n'
                                ' libapt-pkg structures allowing Python 3 programs to easily '
                                'perform a\n'
                                ' variety of functions, such as:\n'
                                ' .\n'
                                '  - Access to the APT configuration system\n'
                                '  - Access to the APT package information database\n'
                                '  - Parsing of Debian package control files, and other files with '
                                'a\n'
                                '    similar structure\n'
                                ' .\n'
                                " The included 'aptsources' Python interface provides an "
                                'abstraction of\n'
                                ' the sources.list configuration on the repository and the distro '
                                'level.',
                 'Essential': 'no',
                 'Installed-Size': '698',
                 'Maintainer': 'APT Development Team <deity@lists.debian.org>',
                 'Multi-Arch': 'allowed',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'lsb-release, iso-codes',
                 'Replaces': 'python-apt (<< 0.7.98+nmu1)',
                 'Section': 'python',
                 'Source': 'python-apt',
                 'Status': 'install ok installed',
                 'Suggests': 'python-apt-doc, apt',
                 'Summary': 'Python 3 interface to libapt-pkg',
                 'Version': '3.0.0'},
 'python3-attr': {'Architecture': 'all',
                  'Depends': 'python3:any',
                  'Description': 'Attributes without boilerplate (Python 3)\n'
                                 ' attrs is an MIT-licensed Python package with class decorators '
                                 'that ease the\n'
                                 ' chores of implementing the most common attribute-related object '
                                 'protocols.\n'
                                 ' .\n'
                                 ' You just specify the attributes to work with and attrs gives '
                                 'you:\n'
                                 '   - a nice human-readable __repr__,\n'
                                 '   - a complete set of comparison methods,\n'
                                 '   - an initializer,\n'
                                 '   - and much more\n'
                                 ' without writing dull boilerplate code again and again.\n'
                                 ' .\n'
                                 ' This package contains attrs packaged for Python 3.',
                  'Essential': 'no',
                  'Homepage': 'https://attrs.readthedocs.org/',
                  'Installed-Size': '268',
                  'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                  'Multi-Arch': 'no',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'python',
                  'Source': 'python-attrs',
                  'Status': 'install ok installed',
                  'Suggests': 'python-attr-doc',
                  'Summary': 'Attributes without boilerplate (Python 3)',
                  'Version': '25.3.0-1'},
 'python3-bcrypt': {'Architecture': 'amd64',
                    'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, libc6 (>= '
                               '2.34), libgcc-s1 (>= 4.2)',
                    'Description': 'password hashing library for Python 3\n'
                                   ' bcrypt is a Python module which provides a password hashing '
                                   'method based on\n'
                                   ' the Blowfish password hashing algorithm, as described in\n'
                                   ' "A Future-Adaptable Password Scheme" by Niels Provos and '
                                   'David Mazieres:\n'
                                   ' http://static.usenix.org/events/usenix99/provos.html.\n'
                                   ' .\n'
                                   ' This package provides the bcrypt Python module for Python '
                                   '3.x.',
                    'Essential': 'no',
                    'Homepage': 'https://github.com/pyca/bcrypt',
                    'Installed-Size': '555',
                    'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Section': 'python',
                    'Source': 'python-bcrypt (4.2.0-2.1)',
                    'Status': 'install ok installed',
                    'Summary': 'password hashing library for Python 3',
                    'Version': '4.2.0-2.1+b1'},
 'python3-blinker': {'Architecture': 'all',
                     'Depends': 'python3:any',
                     'Description': 'Fast, simple object-to-object and broadcast signaling '
                                    '(Python3)\n'
                                    ' Blinker provides fast & simple object-to-object and '
                                    'broadcast signaling\n'
                                    ' for Python objects. Interested signal receivers can '
                                    'subscribe to specific\n'
                                    ' senders or receive signals sent by any sender.\n'
                                    ' .\n'
                                    ' The core of Blinker is quite small but provides powerful '
                                    'features:\n'
                                    '  * a global registry of named signals\n'
                                    '  * anonymous signals\n'
                                    '  * custom name registries\n'
                                    '  * permanently or temporarily connected receivers\n'
                                    '  * automatically disconnected receivers via weak '
                                    'referencing\n'
                                    '  * sending arbitrary data payloads\n'
                                    '  * collecting return values from signal receivers\n'
                                    '  * thread safety\n'
                                    ' .\n'
                                    ' This package contains the Python 3 version.',
                     'Essential': 'no',
                     'Homepage': 'https://github.com/pallets-eco/blinker',
                     'Installed-Size': '45',
                     'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                     'Multi-Arch': 'no',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'python',
                     'Source': 'blinker',
                     'Status': 'install ok installed',
                     'Suggests': 'python-blinker-doc',
                     'Summary': 'Fast, simple object-to-object and broadcast signaling (Python3)',
                     'Version': '1.9.0-1'},
 'python3-certifi': {'Architecture': 'all',
                     'Depends': 'ca-certificates, python3:any',
                     'Description': 'root certificates for validating SSL certs and verifying TLS '
                                    'hosts (python3)\n'
                                    ' Certifi is a carefully curated collection of Root '
                                    'Certificates for\n'
                                    ' validating the trustworthiness of SSL certificates while '
                                    'verifying\n'
                                    ' the identity of TLS hosts. It has been extracted from the '
                                    'Requests\n'
                                    ' project.\n'
                                    ' .\n'
                                    ' The version of certifi in this Debian package is patched to '
                                    'return\n'
                                    ' the location of Debian-provided CA certificates, instead of '
                                    'those\n'
                                    ' packaged by upstream.\n'
                                    ' .\n'
                                    ' This is the python3 package.',
                     'Essential': 'no',
                     'Homepage': 'https://github.com/certifi/python-certifi',
                     'Installed-Size': '41',
                     'Maintainer': 'Sebastien Delafond <seb@debian.org>',
                     'Multi-Arch': 'no',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'python',
                     'Source': 'python-certifi',
                     'Status': 'install ok installed',
                     'Summary': 'root certificates for validating SSL certs and verifying TLS '
                                'hosts (python3)',
                     'Version': '2025.1.31+ds-1'},
 'python3-cffi-backend': {'Architecture': 'amd64',
                          'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), libc6 (>= 2.38), '
                                     'libffi8 (>= 3.4)',
                          'Description': 'Foreign Function Interface for Python 3 calling C code - '
                                         'runtime\n'
                                         ' Convenient and reliable way of calling C code from '
                                         'Python 3.\n'
                                         ' .\n'
                                         ' The aim of this project is to provide a convenient and '
                                         'reliable way of calling\n'
                                         ' C code from Python. It keeps Python logic in Python, '
                                         'and minimises the C\n'
                                         ' required. It is able to work at either the C API or ABI '
                                         'level, unlike most\n'
                                         ' other approaches, that only support the ABI level.\n'
                                         ' .\n'
                                         ' This package contains the runtime support for pre-built '
                                         'cffi modules.',
                          'Essential': 'no',
                          'Homepage': 'https://cffi.readthedocs.org/',
                          'Installed-Size': '238',
                          'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                          'Multi-Arch': 'same',
                          'Priority': 'optional',
                          'Protected': 'no',
                          'Provides': 'python3-cffi-backend-api-9729, python3-cffi-backend-api-max '
                                      '(= 10495), python3-cffi-backend-api-min (= 9729)',
                          'Section': 'python',
                          'Source': 'python-cffi',
                          'Status': 'install ok installed',
                          'Summary': 'Foreign Function Interface for Python 3 calling C code - '
                                     'runtime',
                          'Version': '1.17.1-3'},
 'python3-chardet': {'Architecture': 'all',
                     'Breaks': 'python-chardet (<< 3.0.4-6)',
                     'Depends': 'python3:any',
                     'Description': 'Universal Character Encoding Detector (Python3)\n'
                                    " Chardet is a continuation of Mark Pilgrim's excellent "
                                    'original chardet port\n'
                                    " from C, and Ian Cordasco's charade Python 3-compatible "
                                    'fork.\n'
                                    ' Chardet takes a sequence of bytes in an unknown character '
                                    'encoding, and\n'
                                    ' attempts to determine the encoding.\n'
                                    ' .\n'
                                    ' Supported encodings:\n'
                                    '  * Big5, GB2312/GB18030, EUC-TW, HZ-GB-2312, and ISO-2022-CN '
                                    '(Traditional\n'
                                    '    and Simplified Chinese)\n'
                                    '  * EUC-JP, SHIFT_JIS, and ISO-2022-JP (Japanese)\n'
                                    '  * EUC-KR and ISO-2022-KR (Korean)\n'
                                    '  * KOI8-R, MacCyrillic, IBM855, IBM866, ISO-8859-5, and '
                                    'windows-1251 (Russian)\n'
                                    '  * ISO-8859-2 and windows-1250 (Hungarian)\n'
                                    '  * ISO-8859-5 and windows-1251 (Bulgarian)\n'
                                    '  * ISO-8859-1 and windows-1252 (Western European languages)\n'
                                    '  * ISO-8859-7 and windows-1253 (Greek)\n'
                                    '  * ISO-8859-8 and windows-1255 (Visual and Logical Hebrew)\n'
                                    '  * TIS-620 (Thai)\n'
                                    '  * UTF-32 BE, LE, 3412-ordered, or 2143-ordered (with a '
                                    'BOM)\n'
                                    '  * UTF-16 BE or LE (with a BOM)\n'
                                    '  * UTF-8 (with or without a BOM)\n'
                                    '  * ASCII\n'
                                    ' .\n'
                                    ' This library is a port of the auto-detection code in '
                                    'Mozilla.\n'
                                    ' .\n'
                                    ' This package contains the Python 3 version of the library.',
                     'Essential': 'no',
                     'Homepage': 'https://github.com/chardet/chardet',
                     'Installed-Size': '1141',
                     'Maintainer': 'Piotr Ożarowski <piotr@debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Replaces': 'python-chardet (<< 3.0.4-6)',
                     'Section': 'python',
                     'Source': 'chardet',
                     'Status': 'install ok installed',
                     'Summary': 'Universal Character Encoding Detector (Python3)',
                     'Version': '5.2.0+dfsg-2'},
 'python3-charset-normalizer': {'Architecture': 'amd64',
                                'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, '
                                           'libc6 (>= 2.14)',
                                'Description': 'charset, encoding and language detection (Python '
                                               '3)\n'
                                               ' charset-normalizer is a library for detection of '
                                               'charsets, encodings,\n'
                                               ' and languages in Python programs. It can be '
                                               'compared to chardet, with\n'
                                               ' a different approach, which intends to make it '
                                               'faster and more reliable.\n'
                                               ' charset-normalizer can also detect natural '
                                               'languages.\n'
                                               ' .\n'
                                               ' All IANA character set names for which the Python '
                                               'core library provides\n'
                                               ' codecs are supported.\n'
                                               ' .\n'
                                               ' This package installs the library for Python 3.',
                                'Essential': 'no',
                                'Homepage': 'https://github.com/ousret/charset_normalizer',
                                'Installed-Size': '495',
                                'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                                'Multi-Arch': 'no',
                                'Priority': 'optional',
                                'Protected': 'no',
                                'Section': 'python',
                                'Source': 'python-charset-normalizer',
                                'Status': 'install ok installed',
                                'Suggests': 'python-charset-normalizer-doc',
                                'Summary': 'charset, encoding and language detection (Python 3)',
                                'Version': '3.4.2-1'},
 'python3-configobj': {'Architecture': 'all',
                       'Depends': 'python3:any',
                       'Description': 'simple but powerful config file reader and writer for '
                                      'Python 3\n'
                                      ' ConfigObj is a simple but powerful config file reader and '
                                      'writer: an\n'
                                      ' ini file round tripper. Its main feature is that it is '
                                      'very easy to\n'
                                      " use, with a straightforward programmer's interface and a "
                                      'simple\n'
                                      ' syntax for config files. It has lots of other features, '
                                      'though:\n'
                                      ' .\n'
                                      '  * Nested sections (subsections), to any level\n'
                                      '  * List values\n'
                                      '  * Multiple line values\n'
                                      '  * String interpolation (substitution)\n'
                                      '  * Integrated with a powerful validation system\n'
                                      '    + including automatic type checking/conversion\n'
                                      '    + and allowing default values\n'
                                      '    + repeated sections\n'
                                      '  * All comments in the file are preserved\n'
                                      '  * The order of keys/sections is preserved\n'
                                      '  * Full Unicode support\n'
                                      '  * Powerful unrepr mode for storing/retrieving Python '
                                      'data-types\n'
                                      ' .\n'
                                      '  This is the Python 3 version of the package.',
                       'Essential': 'no',
                       'Homepage': 'http://www.voidspace.org.uk/python/configobj.html',
                       'Installed-Size': '162',
                       'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                       'Multi-Arch': 'foreign',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'python',
                       'Source': 'configobj',
                       'Status': 'install ok installed',
                       'Suggests': 'python-configobj-doc',
                       'Summary': 'simple but powerful config file reader and writer for Python 3',
                       'Version': '5.0.9-1'},
 'python3-cryptography': {'Architecture': 'amd64',
                          'Depends': 'python3-bcrypt, python3 (>= 3~), '
                                     'python3-cffi-backend-api-min (<= 9729), '
                                     'python3-cffi-backend-api-max (>= 9729), python3:any, libc6 '
                                     '(>= 2.34), libgcc-s1 (>= 4.2), libssl3t64 (>= 3.0.0)',
                          'Description': 'Python library exposing cryptographic recipes and '
                                         'primitives\n'
                                         ' The cryptography library is designed to be a '
                                         '"one-stop-shop" for\n'
                                         ' all your cryptographic needs in Python.\n'
                                         ' .\n'
                                         ' As an alternative to the libraries that came before it, '
                                         'cryptography\n'
                                         ' tries to address some of the issues with those '
                                         'libraries:\n'
                                         '  - Lack of PyPy and Python 3 support.\n'
                                         '  - Lack of maintenance.\n'
                                         '  - Use of poor implementations of algorithms (i.e. ones '
                                         'with known\n'
                                         '    side-channel attacks).\n'
                                         '  - Lack of high level, "Cryptography for humans", '
                                         'APIs.\n'
                                         '  - Absence of algorithms such as AES-GCM.\n'
                                         '  - Poor introspectability, and thus poor testability.\n'
                                         '  - Extremely error prone APIs, and bad defaults.',
                          'Essential': 'no',
                          'Homepage': 'https://cryptography.io/',
                          'Installed-Size': '3866',
                          'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                          'Multi-Arch': 'no',
                          'Priority': 'optional',
                          'Protected': 'no',
                          'Section': 'python',
                          'Source': 'python-cryptography',
                          'Status': 'install ok installed',
                          'Suggests': 'python-cryptography-doc, python3-cryptography-vectors',
                          'Summary': 'Python library exposing cryptographic recipes and primitives',
                          'Version': '43.0.0-3+deb13u1'},
 'python3-dbus': {'Architecture': 'amd64',
                  'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, libc6 (>= 2.4), '
                             'libdbus-1-3 (>= 1.10), libglib2.0-0t64 (>= 2.16.0)',
                  'Description': 'simple interprocess messaging system (Python 3 interface)\n'
                                 ' D-Bus is a message bus, used for sending messages between '
                                 'applications.\n'
                                 ' Conceptually, it fits somewhere in between raw sockets and '
                                 'CORBA in\n'
                                 ' terms of complexity.\n'
                                 ' .\n'
                                 ' This package provides a Python 3 interface to D-Bus.\n'
                                 ' .\n'
                                 ' See the dbus description for more information about D-Bus in '
                                 'general.',
                  'Essential': 'no',
                  'Homepage': 'https://www.freedesktop.org/wiki/Software/DBusBindings#Python',
                  'Installed-Size': '415',
                  'Maintainer': 'Utopia Maintenance Team '
                                '<pkg-utopia-maintainers@lists.alioth.debian.org>',
                  'Multi-Arch': 'no',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Recommends': 'python3-gi',
                  'Section': 'python',
                  'Source': 'dbus-python',
                  'Status': 'install ok installed',
                  'Suggests': 'python-dbus-doc',
                  'Summary': 'simple interprocess messaging system (Python 3 interface)',
                  'Version': '1.4.0-1'},
 'python3-debconf': {'Architecture': 'all',
                     'Depends': 'debconf (= 1.5.91), python3:any',
                     'Description': 'interact with debconf from Python 3\n'
                                    ' Debconf is a configuration management system for debian '
                                    'packages. Packages\n'
                                    ' use Debconf to ask questions when they are installed.\n'
                                    ' .\n'
                                    ' This package provides a debconf module to allow Python 3 '
                                    'programs to\n'
                                    ' interact with a debconf frontend.',
                     'Essential': 'no',
                     'Installed-Size': '19',
                     'Maintainer': 'Debconf Developers <debconf-devel@lists.alioth.debian.org>',
                     'Multi-Arch': 'no',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'python',
                     'Source': 'debconf',
                     'Status': 'install ok installed',
                     'Summary': 'interact with debconf from Python 3',
                     'Version': '1.5.91'},
 'python3-debian': {'Architecture': 'all',
                    'Depends': 'python3-charset-normalizer, python3:any',
                    'Description': 'Python 3 modules to work with Debian-related data formats\n'
                                   ' This package provides Python 3 modules that abstract many '
                                   'formats of Debian\n'
                                   ' related files. Currently handled are:\n'
                                   '  * Debtags information (debian.debtags module)\n'
                                   '  * debian/changelog (debian.changelog module)\n'
                                   '  * Packages files, pdiffs (debian.debian_support module)\n'
                                   '  * Control files of single or multiple RFC822-style '
                                   'paragraphs, e.g.\n'
                                   '    debian/control, .changes, .dsc, Packages, Sources, '
                                   'Release, etc.\n'
                                   '    (debian.deb822 module)\n'
                                   '  * Raw .deb and .ar files, with (read-only) access to '
                                   'contained\n'
                                   '    files and meta-information',
                    'Essential': 'no',
                    'Homepage': 'https://salsa.debian.org/python-debian-team/python-debian',
                    'Installed-Size': '608',
                    'Maintainer': 'Debian python-debian Maintainers '
                                  '<pkg-python-debian-maint@lists.alioth.debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Section': 'python',
                    'Source': 'python-debian',
                    'Status': 'install ok installed',
                    'Suggests': 'gpgv, python3-apt, zstd',
                    'Summary': 'Python 3 modules to work with Debian-related data formats',
                    'Version': '1.0.1'},
 'python3-debianbts': {'Architecture': 'all',
                       'Depends': 'python3:any',
                       'Description': "Python interface to Debian's Bug Tracking System\n"
                                      ' This package provides the debianbts module, which allows '
                                      "one to query Debian's\n"
                                      " BTS via it's SOAP-interface and returns the answer in "
                                      "Python's native data\n"
                                      ' types.',
                       'Essential': 'no',
                       'Installed-Size': '54',
                       'Maintainer': 'Bastian Venthur <venthur@debian.org>',
                       'Multi-Arch': 'no',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'python',
                       'Source': 'python-debianbts',
                       'Status': 'install ok installed',
                       'Summary': "Python interface to Debian's Bug Tracking System",
                       'Version': '4.1.1'},
 'python3-distro': {'Architecture': 'all',
                    'Depends': 'lsb-release, python3:any',
                    'Description': 'Linux OS platform information API\n'
                                   ' distro (for: Linux Distribution) provides information about '
                                   'the Linux\n'
                                   ' distribution it runs on, such as a reliable machine-readable '
                                   'ID, or version\n'
                                   ' information.\n'
                                   ' .\n'
                                   " It is a renewed alternative implementation for Python's "
                                   'original\n'
                                   ' platform.linux_distribution function, but it also provides '
                                   'much more\n'
                                   " functionality which isn't necessarily Python bound like a "
                                   'command-line\n'
                                   ' interface.\n'
                                   ' .\n'
                                   ' This is the Python 3 version of the library.',
                    'Essential': 'no',
                    'Homepage': 'https://github.com/python-distro/distro',
                    'Installed-Size': '83',
                    'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                    'Multi-Arch': 'foreign',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Section': 'python',
                    'Source': 'python-distro',
                    'Status': 'install ok installed',
                    'Summary': 'Linux OS platform information API',
                    'Version': '1.9.0-1'},
 'python3-distro-info': {'Architecture': 'all',
                         'Depends': 'distro-info-data (>= 0.46), python3:any',
                         'Description': "information about distributions' releases (Python 3 "
                                        'module)\n'
                                        ' Information about all releases of Debian and Ubuntu.\n'
                                        ' .\n'
                                        ' This package contains a Python 3 module for parsing the '
                                        'data in\n'
                                        ' distro-info-data. There is also a command line interface '
                                        'in the distro-info\n'
                                        ' package.',
                         'Essential': 'no',
                         'Installed-Size': '42',
                         'Maintainer': 'Benjamin Drung <bdrung@debian.org>',
                         'Multi-Arch': 'no',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Section': 'python',
                         'Source': 'distro-info',
                         'Status': 'install ok installed',
                         'Summary': "information about distributions' releases (Python 3 module)",
                         'Version': '1.13'},
 'python3-idna': {'Architecture': 'all',
                  'Depends': 'python3:any',
                  'Description': 'Python IDNA2008 (RFC 5891) handling (Python 3)\n'
                                 ' A library to support the Internationalised Domain Names in '
                                 'Applications (IDNA)\n'
                                 ' protocol as specified in RFC 5891. This version of the protocol '
                                 'is often\n'
                                 ' referred to as “IDNA2008” and can produce different results '
                                 'from the earlier\n'
                                 ' standard from 2003.\n'
                                 ' .\n'
                                 ' The library is also intended to act as a suitable drop-in '
                                 'replacement for the\n'
                                 ' “encodings.idna” module that comes with the Python standard '
                                 'library but\n'
                                 ' currently only supports the older 2003 specification.\n'
                                 ' .\n'
                                 ' This package contains the module for Python 3.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/kjd/idna',
                  'Installed-Size': '373',
                  'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'python',
                  'Source': 'python-idna',
                  'Status': 'install ok installed',
                  'Summary': 'Python IDNA2008 (RFC 5891) handling (Python 3)',
                  'Version': '3.10-1+deb13u1'},
 'python3-jinja2': {'Architecture': 'all',
                    'Breaks': 'python-jinja2 (<< 2.11.1-1)',
                    'Depends': 'python3-markupsafe (>= 2.0), python3:any',
                    'Description': 'small but fast and easy to use stand-alone template engine\n'
                                   ' Jinja2 is a template engine written in pure Python. It '
                                   'provides a Django\n'
                                   ' inspired non-XML syntax but supports inline expressions and '
                                   'an optional\n'
                                   ' sandboxed environment.\n'
                                   ' .\n'
                                   ' The key-features are:\n'
                                   '  * Configurable syntax. If you are generating LaTeX or other '
                                   'formats with\n'
                                   '    Jinja2 you can change the delimiters to something that '
                                   'integrates better\n'
                                   '    into the LaTeX markup.\n'
                                   '  * Fast. While performance is not the primarily target of '
                                   'Jinja2 it’s\n'
                                   '    surprisingly fast. The overhead compared to regular Python '
                                   'code was reduced\n'
                                   '    to the very minimum.\n'
                                   '  * Easy to debug. Jinja2 integrates directly into the Python '
                                   'traceback system\n'
                                   '    which allows you to debug Jinja2 templates with regular '
                                   'Python debugging\n'
                                   '    helpers.\n'
                                   '  * Secure. It’s possible to evaluate untrusted template code '
                                   'if the optional\n'
                                   '    sandbox is enabled. This allows Jinja2 to be used as '
                                   'templating language\n'
                                   '    for applications where users may modify the template '
                                   'design.',
                    'Essential': 'no',
                    'Homepage': 'http://jinja.pocoo.org/',
                    'Installed-Size': '532',
                    'Maintainer': 'Piotr Ożarowski <piotr@debian.org>',
                    'Multi-Arch': 'no',
                    'Priority': 'optional',
                    'Protected': 'no',
                    'Recommends': 'python3-babel',
                    'Replaces': 'python-jinja2 (<< 2.11.1-1)',
                    'Section': 'python',
                    'Source': 'jinja2',
                    'Status': 'install ok installed',
                    'Suggests': 'python-jinja2-doc',
                    'Summary': 'small but fast and easy to use stand-alone template engine',
                    'Version': '3.1.6-1'},
 'python3-json-pointer': {'Architecture': 'all',
                          'Depends': 'python3:any',
                          'Description': 'resolve JSON pointers - Python 3.x\n'
                                         ' Python-json-pointer is a small library to resolve JSON '
                                         'pointers according to\n'
                                         ' the IETF draft specification. JSON Pointer defines a '
                                         'string syntax for\n'
                                         ' identifying a specific value within a JavaScript Object '
                                         'Notation (JSON)\n'
                                         ' document.\n'
                                         ' .\n'
                                         ' This package provides the module for Python 3.x.',
                          'Essential': 'no',
                          'Homepage': 'https://github.com/stefankoegl/python-json-pointer',
                          'Installed-Size': '45',
                          'Maintainer': 'Debian OpenStack <team+openstack@tracker.debian.org>',
                          'Multi-Arch': 'foreign',
                          'Priority': 'optional',
                          'Protected': 'no',
                          'Section': 'python',
                          'Source': 'python-json-pointer',
                          'Status': 'install ok installed',
                          'Summary': 'resolve JSON pointers - Python 3.x',
                          'Version': '2.4-3'},
 'python3-jsonpatch': {'Architecture': 'all',
                       'Depends': 'python3-json-pointer, python3:any',
                       'Description': 'library to apply JSON patches - Python 3.x\n'
                                      ' Python-json-patch is a Python module (a library) to apply '
                                      'JSON Patches\n'
                                      ' according to the IETF draft specification.\n'
                                      ' .\n'
                                      ' From the IETF site:\n'
                                      ' .\n'
                                      ' JavaScript Object Notation (JSON) [RFC4627] is a common '
                                      'format for the\n'
                                      ' exchange and storage of structured data.  HTTP PATCH '
                                      '[RFC5789] extends the\n'
                                      ' Hypertext Transfer Protocol (HTTP) [RFC2616] with a method '
                                      'to perform partial\n'
                                      ' modifications to resources.\n'
                                      ' .\n'
                                      ' JSON Patch is a format (identified by the media type '
                                      '"application/\n'
                                      ' json-patch") for expressing a sequence of operations to '
                                      'apply to a target JSON\n'
                                      ' document, suitable for use with the HTTP PATCH method.\n'
                                      ' .\n'
                                      ' This format is also potentially useful in other cases when '
                                      "it's necessary to\n"
                                      ' make partial updates to a JSON document.\n'
                                      ' .\n'
                                      ' This package provides the Python 3.x module.',
                       'Essential': 'no',
                       'Homepage': 'https://github.com/stefankoegl/python-json-patch',
                       'Installed-Size': '58',
                       'Maintainer': 'Debian OpenStack <team+openstack@tracker.debian.org>',
                       'Multi-Arch': 'no',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'python',
                       'Source': 'python-json-patch',
                       'Status': 'install ok installed',
                       'Summary': 'library to apply JSON patches - Python 3.x',
                       'Version': '1.32-5'},
 'python3-jsonschema': {'Architecture': 'all',
                        'Depends': 'python3-attr, python3-jsonschema-specifications, '
                                   'python3-referencing, python3-rpds-py, python3:any',
                        'Description': 'An(other) implementation of JSON Schema\n'
                                       ' JSON Schema is a specification for a JSON-based format '
                                       'for defining the\n'
                                       ' structure of JSON data. JSON Schema provides a contract '
                                       'for what JSON data is\n'
                                       ' required for a given application and how it can be '
                                       'modified, much like what\n'
                                       ' XML Schema provides for XML. JSON Schema is intended to '
                                       'provide validation,\n'
                                       ' documentation, and interaction control of JSON data.\n'
                                       ' .\n'
                                       ' This package has full support for Draft 2020-12, Draft '
                                       '2019-09, Draft 7,\n'
                                       ' Draft 6, Draft 4 and Draft 3.',
                        'Essential': 'no',
                        'Homepage': 'https://github.com/Julian/jsonschema',
                        'Installed-Size': '485',
                        'Maintainer': 'Debian OpenStack <team+openstack@tracker.debian.org>',
                        'Multi-Arch': 'no',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Recommends': 'python3-fqdn, python3-idna, python3-isoduration, '
                                      'python3-json-pointer, python3-rfc3339-validator, '
                                      'python3-rfc3986-validator, python3-rfc3987, '
                                      'python3-uritemplate, python3-webcolors',
                        'Section': 'python',
                        'Source': 'python-jsonschema',
                        'Status': 'install ok installed',
                        'Suggests': 'python-jsonschema-doc',
                        'Summary': 'An(other) implementation of JSON Schema',
                        'Version': '4.19.2-6'},
 'python3-jsonschema-specifications': {'Architecture': 'all',
                                       'Depends': 'python3-referencing, python3-rpds-py, '
                                                  'python3-importlib-resources | '
                                                  'python3-supported-min (>= 3.9), python3:any',
                                       'Description': 'JSON Schema meta-schemas and vocabularies, '
                                                      'exposed as a Registry\n'
                                                      ' This package contains JSON support files '
                                                      'from the JSON Schema Specifications\n'
                                                      ' (metaschemas, vocabularies, etc.), '
                                                      'packaged for runtime access from Python as\n'
                                                      ' a referencing-based Schema Registry.\n'
                                                      ' .\n'
                                                      ' This package contains the Python 3.x '
                                                      'module.',
                                       'Essential': 'no',
                                       'Homepage': 'https://github.com/python-jsonschema/jsonschema-specifications',
                                       'Installed-Size': '81',
                                       'Maintainer': 'Debian OpenStack '
                                                     '<team+openstack@tracker.debian.org>',
                                       'Multi-Arch': 'no',
                                       'Priority': 'optional',
                                       'Protected': 'no',
                                       'Section': 'python',
                                       'Source': 'python-jsonschema-specifications',
                                       'Status': 'install ok installed',
                                       'Summary': 'JSON Schema meta-schemas and vocabularies, '
                                                  'exposed as a Registry',
                                       'Version': '2023.12.1-2'},
 'python3-jwt': {'Architecture': 'all',
                 'Depends': 'python3:any',
                 'Description': 'Python 3 implementation of JSON Web Token\n'
                                ' PyJWT implements the JSON Web Token draft 01, a way of '
                                'representing\n'
                                ' signed content using JSON data structures.\n'
                                ' .\n'
                                ' Supported algorithms for cryptographic signing:\n'
                                ' .\n'
                                '   * HS256 - HMAC using SHA-256 hash algorithm (default)\n'
                                '   * HS384 - HMAC using SHA-384 hash algorithm\n'
                                '   * HS512 - HMAC using SHA-512 hash algorithm\n'
                                '   * ES256 - ECDSA signature algorithm using SHA-256 hash '
                                'algorithm\n'
                                '   * ES256K - ECDSA signature algorithm with secp256k1 curve '
                                'using SHA-256\n'
                                '              hash algorithm\n'
                                '   * ES384 - ECDSA signature algorithm using SHA-384 hash '
                                'algorithm\n'
                                '   * ES512 - ECDSA signature algorithm using SHA-512 hash '
                                'algorithm\n'
                                '   * RS256 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-256 '
                                'hash\n'
                                '             algorithm\n'
                                '   * RS384 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-384 '
                                'hash\n'
                                '             algorithm\n'
                                '   * RS512 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-512 '
                                'hash\n'
                                '             algorithm\n'
                                '   * PS256 - RSASSA-PSS signature using SHA-256 and MGF1 padding '
                                'with SHA-256\n'
                                '   * PS384 - RSASSA-PSS signature using SHA-384 and MGF1 padding '
                                'with SHA-384\n'
                                '   * PS512 - RSASSA-PSS signature using SHA-512 and MGF1 padding '
                                'with SHA-512\n'
                                '   * EdDSA - Both Ed25519 signature using SHA-512 and Ed448 '
                                'signature using\n'
                                '             SHA-3 are supported. Ed25519 and Ed448 provide '
                                '128-bit and\n'
                                '             224-bit security respectively\n'
                                ' .\n'
                                ' Supported reserved claim names:\n'
                                '   - "exp" (Expiration Time) Claim\n'
                                ' .\n'
                                ' This package contains the Python 3 version of the library.',
                 'Essential': 'no',
                 'Homepage': 'https://github.com/jpadilla/pyjwt',
                 'Installed-Size': '118',
                 'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                 'Multi-Arch': 'no',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'python3-cryptography',
                 'Section': 'python',
                 'Source': 'pyjwt',
                 'Status': 'install ok installed',
                 'Suggests': 'python-jwt-doc, python3-crypto',
                 'Summary': 'Python 3 implementation of JSON Web Token',
                 'Version': '2.10.1-2+deb13u1'},
 'python3-markupsafe': {'Architecture': 'amd64',
                        'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, libc6 (>= '
                                   '2.14)',
                        'Description': 'HTML/XHTML/XML string library\n'
                                       ' MarkupSafe is a Python library implementing a unicode '
                                       'subclass that is\n'
                                       ' aware of HTML escaping rules. It can be used to implement '
                                       'automatic\n'
                                       ' string escaping.',
                        'Essential': 'no',
                        'Homepage': 'https://palletsprojects.com/p/markupsafe/',
                        'Installed-Size': '53',
                        'Maintainer': 'Piotr Ożarowski <piotr@debian.org>',
                        'Multi-Arch': 'no',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Section': 'python',
                        'Source': 'markupsafe (2.1.5-1)',
                        'Status': 'install ok installed',
                        'Summary': 'HTML/XHTML/XML string library',
                        'Version': '2.1.5-1+b3'},
 'python3-minimal': {'Architecture': 'amd64',
                     'Depends': 'dpkg (>= 1.13.20)',
                     'Description': 'minimal subset of the Python language (default python3 '
                                    'version)\n'
                                    ' This package contains the interpreter and some essential '
                                    "modules.  It's used\n"
                                    ' in the boot process for some basic tasks.\n'
                                    ' See /usr/share/doc/python3.13-minimal/README.Debian for a '
                                    'list of the modules\n'
                                    ' contained in this package.',
                     'Essential': 'no',
                     'Homepage': 'https://www.python.org/',
                     'Installed-Size': '112',
                     'Maintainer': 'Matthias Klose <doko@debian.org>',
                     'Multi-Arch': 'allowed',
                     'Pre-Depends': 'python3.13-minimal (>= 3.13.5-1~)',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'python',
                     'Source': 'python3-defaults',
                     'Status': 'install ok installed',
                     'Summary': 'minimal subset of the Python language (default python3 version)',
                     'Version': '3.13.5-1'},
 'python3-netplan': {'Architecture': 'amd64',
                     'Breaks': 'netplan.io (<< 0.107-3~)',
                     'Depends': 'python3 (>= 3~), python3:any, libc6 (>= 2.4), libnetplan1 (= '
                                '1.1.2-7), python3-cffi-backend',
                     'Description': 'Declarative network configuration Python bindings\n'
                                    ' Netplan reads YAML network configuration files which are '
                                    'written\n'
                                    ' by administrators, installers, cloud image instantiations, '
                                    'or other OS\n'
                                    ' deployments. During early boot it then generates backend '
                                    'specific\n'
                                    ' configuration files in /run to hand off control of devices '
                                    'to a particular\n'
                                    ' networking daemon.\n'
                                    ' .\n'
                                    ' Currently supported backends are networkd and '
                                    'NetworkManager.\n'
                                    ' .\n'
                                    ' This package provides a CFFI based Python bindings to '
                                    'libnetplan.',
                     'Essential': 'no',
                     'Homepage': 'https://netplan.io/',
                     'Installed-Size': '153',
                     'Maintainer': 'Debian Networking Team <team+networking@tracker.debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Replaces': 'netplan.io (<< 0.107-3~)',
                     'Section': 'python',
                     'Source': 'netplan.io',
                     'Status': 'install ok installed',
                     'Summary': 'Declarative network configuration Python bindings',
                     'Version': '1.1.2-7'},
 'python3-oauthlib': {'Architecture': 'all',
                      'Depends': 'python3:any, python3-blinker, python3-cryptography, python3-jwt',
                      'Description': 'generic, spec-compliant implementation of OAuth for Python3\n'
                                     ' OAuthLib is a generic utility which implements the logic of '
                                     'OAuth without\n'
                                     ' assuming a specific HTTP request object. It can be used to '
                                     'graft OAuth support\n'
                                     ' onto HTTP libraries.\n'
                                     ' .\n'
                                     ' OAuth 1 is fully supported per the RFC for both clients and '
                                     'providers.\n'
                                     ' .\n'
                                     ' OAuth 2 client and provider support for:\n'
                                     ' .\n'
                                     '   - Authorization Code Grant\n'
                                     '   - Implicit Grant\n'
                                     '   - Client Credentials Grant\n'
                                     '   - Resource Owner Password Credentials Grant\n'
                                     '   - Refresh Tokens\n'
                                     '   - Bearer Tokens\n'
                                     '   - Draft MAC tokens\n'
                                     '   - Token Revocation\n'
                                     '   - OpenID Connect Authentication\n'
                                     ' .\n'
                                     ' This package contains the Python 3 version of the library.',
                      'Essential': 'no',
                      'Homepage': 'https://github.com/idan/oauthlib',
                      'Installed-Size': '562',
                      'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                      'Multi-Arch': 'no',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Section': 'python',
                      'Source': 'python-oauthlib',
                      'Status': 'install ok installed',
                      'Summary': 'generic, spec-compliant implementation of OAuth for Python3',
                      'Version': '3.2.2-3'},
 'python3-referencing': {'Architecture': 'all',
                         'Depends': 'python3-attr, python3-rpds-py, python3-typing-extensions | '
                                    'python3-supported-min (>= 3.13), python3:any',
                         'Description': 'Implementation-agnostic implementation of JSON reference '
                                        'resolution\n'
                                        ' A way for e.g. JSON Schema tooling to resolve the $ref '
                                        'keywords\n'
                                        ' across all drafts without needing to implement support '
                                        'themselves.\n'
                                        ' .\n'
                                        ' This library is meant for use both by implementers of '
                                        'JSON\n'
                                        ' referencing-related tooling – like JSON Schema '
                                        'implementations\n'
                                        ' supporting the $ref keyword – as well as by end-users '
                                        'using said\n'
                                        ' implementations who wish to then configure sets of '
                                        'resources (like\n'
                                        ' schemas) for use at runtime.\n'
                                        ' .\n'
                                        ' This package installs the library for Python 3.',
                         'Essential': 'no',
                         'Homepage': 'https://github.com/python-jsonschema/referencing',
                         'Installed-Size': '139',
                         'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                         'Multi-Arch': 'no',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Section': 'python',
                         'Source': 'referencing',
                         'Status': 'install ok installed',
                         'Summary': 'Implementation-agnostic implementation of JSON reference '
                                    'resolution',
                         'Version': '0.36.2-1'},
 'python3-reportbug': {'Architecture': 'all',
                       'Depends': 'apt, file, python3-apt, python3-debian, python3-debianbts (>= '
                                  '2.10), python3-requests, sensible-utils, python3:any',
                       'Description': 'Python modules for interacting with bug tracking systems\n'
                                      ' reportbug is a tool designed to make the reporting of bugs '
                                      'in Debian\n'
                                      ' and derived distributions relatively painless.\n'
                                      ' .\n'
                                      ' This package includes Python modules which may be reusable '
                                      'by other\n'
                                      ' tools that want to interact with the Debian bug tracking '
                                      'system.\n'
                                      ' .\n'
                                      ' To actually report a bug, install the reportbug package.',
                       'Essential': 'no',
                       'Installed-Size': '374',
                       'Maintainer': 'Reportbug Maintainers <debian-reportbug@lists.debian.org>',
                       'Multi-Arch': 'no',
                       'Priority': 'optional',
                       'Protected': 'no',
                       'Section': 'python',
                       'Source': 'reportbug',
                       'Status': 'install ok installed',
                       'Suggests': 'reportbug',
                       'Summary': 'Python modules for interacting with bug tracking systems',
                       'Version': '13.2.0'},
 'python3-requests': {'Architecture': 'all',
                      'Breaks': 'awscli (<< 1.11.139)',
                      'Depends': 'python3-certifi, python3-charset-normalizer, python3-idna, '
                                 'python3-urllib3 (>= 1.21.1), python3:any, ca-certificates, '
                                 'python3-chardet (>= 3.0.2)',
                      'Description': 'elegant and simple HTTP library for Python3, built for human '
                                     'beings\n'
                                     ' Requests allow you to send HTTP/1.1 requests. You can add '
                                     'headers, form data,\n'
                                     ' multipart files, and parameters with simple Python '
                                     'dictionaries, and access\n'
                                     " the response data in the same way. It's powered by httplib "
                                     'and urllib3, but\n'
                                     ' it does all the hard work and crazy hacks for you.\n'
                                     ' .\n'
                                     ' Features\n'
                                     ' .\n'
                                     '   - International Domains and URLs\n'
                                     '   - Keep-Alive & Connection Pooling\n'
                                     '   - Sessions with Cookie Persistence\n'
                                     '   - Browser-style SSL Verification\n'
                                     '   - Basic/Digest Authentication\n'
                                     '   - Elegant Key/Value Cookies\n'
                                     '   - Automatic Decompression\n'
                                     '   - Unicode Response Bodies\n'
                                     '   - Multipart File Uploads\n'
                                     '   - Connection Timeouts\n'
                                     ' .\n'
                                     ' This package contains the Python 3 version of the library.',
                      'Essential': 'no',
                      'Homepage': 'https://requests.readthedocs.io/',
                      'Installed-Size': '241',
                      'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                      'Multi-Arch': 'foreign',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Section': 'python',
                      'Source': 'requests',
                      'Status': 'install ok installed',
                      'Suggests': 'python3-cryptography, python3-idna (>= 2.5), python3-openssl, '
                                  'python3-socks, python-requests-doc',
                      'Summary': 'elegant and simple HTTP library for Python3, built for human '
                                 'beings',
                      'Version': '2.32.3+dfsg-5+deb13u1'},
 'python3-rpds-py': {'Architecture': 'amd64',
                     'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, libc6 (>= '
                                '2.34), libgcc-s1 (>= 4.2)',
                     'Description': "Python bindings to Rust's persistent data structures (rpds)\n"
                                    ' Python bindings to the Rust rpds crate for persistent data '
                                    'structures.\n'
                                    ' .\n'
                                    " What's here is quite minimal (in transparency, it was "
                                    'written\n'
                                    ' initially to support replacing pyrsistent in the '
                                    'referencing\n'
                                    ' library). If you see something missing (which is very '
                                    'likely), a PR\n'
                                    ' is definitely welcome to add it.',
                     'Essential': 'no',
                     'Homepage': 'https://github.com/crate-py/rpds',
                     'Installed-Size': '772',
                     'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                     'Multi-Arch': 'no',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Section': 'python',
                     'Source': 'rpds-py (0.21.0-2)',
                     'Status': 'install ok installed',
                     'Summary': "Python bindings to Rust's persistent data structures (rpds)",
                     'Version': '0.21.0-2+b1'},
 'python3-urllib3': {'Architecture': 'all',
                     'Depends': 'python3:any',
                     'Description': 'HTTP library with thread-safe connection pooling for Python3\n'
                                    ' urllib3 supports features left out of urllib and urllib2 '
                                    'libraries.\n'
                                    ' .\n'
                                    '   - Re-use the same socket connection for multiple requests '
                                    '(HTTPConnectionPool\n'
                                    '     and HTTPSConnectionPool) (with optional client-side '
                                    'certificate\n'
                                    '     verification).\n'
                                    '   - File posting (encode_multipart_formdata).\n'
                                    '   - Built-in redirection and retries (optional).\n'
                                    '   - Supports gzip and deflate decoding.\n'
                                    '   - Thread-safe and sanity-safe.\n'
                                    '   - Small and easy to understand codebase perfect for '
                                    'extending and\n'
                                    '     building upon.',
                     'Essential': 'no',
                     'Homepage': 'https://urllib3.readthedocs.org',
                     'Installed-Size': '471',
                     'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Recommends': 'ca-certificates',
                     'Section': 'python',
                     'Source': 'python-urllib3',
                     'Status': 'install ok installed',
                     'Suggests': 'python3-brotli, python3-cryptography, python3-idna, '
                                 'python3-openssl, python3-socks',
                     'Summary': 'HTTP library with thread-safe connection pooling for Python3',
                     'Version': '2.3.0-3+deb13u2'},
 'python3-yaml': {'Architecture': 'amd64',
                  'Depends': 'python3 (<< 3.14), python3 (>= 3.13~), python3:any, libc6 (>= 2.14), '
                             'libyaml-0-2',
                  'Description': 'YAML parser and emitter for Python3\n'
                                 ' Python3-yaml is a complete YAML 1.1 parser and emitter for '
                                 'Python3.  It can\n'
                                 ' parse all examples from the specification. The parsing '
                                 'algorithm is simple\n'
                                 ' enough to be a reference for YAML parser implementors. A simple '
                                 'extension API\n'
                                 ' is also provided.  The package is built using libyaml for '
                                 'improved speed.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/yaml/pyyaml',
                  'Installed-Size': '552',
                  'Maintainer': 'Debian Python Team <team+python@tracker.debian.org>',
                  'Multi-Arch': 'allowed',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'python',
                  'Source': 'pyyaml (6.0.2-1)',
                  'Status': 'install ok installed',
                  'Summary': 'YAML parser and emitter for Python3',
                  'Version': '6.0.2-1+b2'},
 'python3.13': {'Architecture': 'amd64',
                'Breaks': 'python3-all (<< 3.6.5~rc1-1), python3-dev (<< 3.6.5~rc1-1), '
                          'python3-venv (<< 3.6.5-2)',
                'Depends': 'python3.13-minimal (= 3.13.5-2+deb13u5), libpython3.13-stdlib (= '
                           '3.13.5-2+deb13u5), media-types | mime-support, tzdata',
                'Description': 'Interactive high-level object-oriented language (version 3.13)\n'
                               ' Python is a high-level, interactive, object-oriented language. '
                               'Its 3.13 version\n'
                               ' includes an extensive class library with lots of goodies for\n'
                               ' network programming, system administration, sounds and graphics.',
                'Essential': 'no',
                'Installed-Size': '830',
                'Maintainer': 'Matthias Klose <doko@debian.org>',
                'Multi-Arch': 'allowed',
                'Priority': 'optional',
                'Protected': 'no',
                'Recommends': 'ca-certificates',
                'Section': 'python',
                'Status': 'install ok installed',
                'Suggests': 'python3.13-venv, python3.13-doc, binutils',
                'Summary': 'Interactive high-level object-oriented language (version 3.13)',
                'Version': '3.13.5-2+deb13u5'},
 'python3.13-minimal': {'Architecture': 'amd64',
                        'Conflicts': 'binfmt-support (<< 1.1.2)',
                        'Depends': 'libpython3.13-minimal (= 3.13.5-2+deb13u5), libexpat1 (>= '
                                   '2.6.0), zlib1g (>= 1:1.2.0)',
                        'Description': 'Minimal subset of the Python language (version 3.13)\n'
                                       ' This package contains the interpreter and some essential '
                                       'modules.  It can\n'
                                       ' be used in the boot process for some basic tasks.\n'
                                       ' See /usr/share/doc/python3.13-minimal/README.Debian for a '
                                       'list of the modules\n'
                                       ' contained in this package.',
                        'Essential': 'no',
                        'Installed-Size': '6768',
                        'Maintainer': 'Matthias Klose <doko@debian.org>',
                        'Multi-Arch': 'allowed',
                        'Pre-Depends': 'libc6 (>= 2.38)',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Recommends': 'python3.13',
                        'Section': 'python',
                        'Source': 'python3.13',
                        'Status': 'install ok installed',
                        'Suggests': 'binfmt-support',
                        'Summary': 'Minimal subset of the Python language (version 3.13)',
                        'Version': '3.13.5-2+deb13u5'},
 'qemu-guest-agent': {'Architecture': 'amd64',
                      'Conffiles': ' /etc/init.d/qemu-guest-agent '
                                   'f61a64ac1e48993023018fd1cff85191\n'
                                   ' /etc/qemu/fsfreeze-hook ef5ea3d92f86a0913aab53e3a05fc997',
                      'Depends': 'libc6 (>= 2.38), libglib2.0-0t64 (>= 2.78.0), libnuma1 (>= '
                                 '2.0.11), libudev1 (>= 183), liburing2 (>= 2.3)',
                      'Description': 'Guest-side qemu-system agent\n'
                                     ' QEMU is a fast processor emulator: currently the package '
                                     'supports Alpha, ARM,\n'
                                     ' CRIS, i386, LoongArch, M68k (ColdFire), MicroBlaze, MIPS, '
                                     'PowerPC, RISC-V,\n'
                                     ' S390x, SH4, SPARC, x86-64, Xtensa and other emulations. By '
                                     'using dynamic\n'
                                     ' translation it achieves reasonable speed while being easy '
                                     'to port on new host\n'
                                     ' CPUs.\n'
                                     ' .\n'
                                     ' This package provides a daemon (agent) to run inside '
                                     'qemu-system\n'
                                     ' guests (full system emulation).  It communicates with the '
                                     'host using\n'
                                     ' a virtio-serial channel org.qemu.guest_agent.0, and allows '
                                     'one to perform\n'
                                     ' some functions in the guest from the host, including:\n'
                                     '  - querying and setting guest system time\n'
                                     '  - performing guest filesystem sync operation\n'
                                     '  - initiating guest shutdown or suspend to ram\n'
                                     '  - accessing guest files\n'
                                     '  - freezing/thawing guest filesystem operations\n'
                                     '  - others.\n'
                                     ' .\n'
                                     ' Install this package on a system which is running as guest '
                                     'inside\n'
                                     ' qemu virtual machine.  It is not used on the host.',
                      'Essential': 'no',
                      'Homepage': 'http://www.qemu.org/',
                      'Installed-Size': '3745',
                      'Maintainer': 'Debian QEMU Team <pkg-qemu-devel@lists.alioth.debian.org>',
                      'Multi-Arch': 'foreign',
                      'Pre-Depends': 'init-system-helpers (>= 1.54~)',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Section': 'otherosfs',
                      'Source': 'qemu',
                      'Status': 'install ok installed',
                      'Summary': 'Guest-side qemu-system agent',
                      'Version': '1:10.0.13+ds-0+deb13u1'},
 'qemu-utils': {'Architecture': 'amd64',
                'Breaks': 'qemu-system-common (<< 1:8.0+dfsg-5~)',
                'Depends': 'libaio1t64 (>= 0.3.93), libc6 (>= 2.38), libfuse3-4 (>= 3.17.2), '
                           'libglib2.0-0t64 (>= 2.78.0), libgmp10 (>= 2:6.3.0+dfsg), '
                           'libgnutls30t64 (>= 3.8.2), libhogweed6t64, libnettle8t64 (>= 3.9~), '
                           'libnuma1 (>= 2.0.11), libselinux1 (>= 3.1~), liburing2 (>= 2.3), '
                           'libzstd1 (>= 1.5.5), zlib1g (>= 1:1.1.4)',
                'Description': 'QEMU utilities\n'
                               ' QEMU is a fast processor emulator: currently the package supports '
                               'Alpha, ARM,\n'
                               ' CRIS, i386, LoongArch, M68k (ColdFire), MicroBlaze, MIPS, '
                               'PowerPC, RISC-V,\n'
                               ' S390x, SH4, SPARC, x86-64, Xtensa and other emulations. By using '
                               'dynamic\n'
                               ' translation it achieves reasonable speed while being easy to port '
                               'on new host\n'
                               ' CPUs.\n'
                               ' .\n'
                               ' This package provides QEMU related utilities:\n'
                               '  * qemu-img: QEMU disk image utility\n'
                               '  * qemu-io:  QEMU disk exerciser\n'
                               '  * qemu-nbd: QEMU disk network block device server',
                'Essential': 'no',
                'Homepage': 'http://www.qemu.org/',
                'Installed-Size': '12510',
                'Maintainer': 'Debian QEMU Team <pkg-qemu-devel@lists.alioth.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'optional',
                'Protected': 'no',
                'Recommends': 'qemu-block-extra (= 1:10.0.13+ds-0+deb13u1)',
                'Replaces': 'qemu-system-common (<< 1:8.0+dfsg-5~)',
                'Section': 'otherosfs',
                'Source': 'qemu',
                'Status': 'install ok installed',
                'Summary': 'QEMU utilities',
                'Version': '1:10.0.13+ds-0+deb13u1'},
 'readline-common': {'Architecture': 'all',
                     'Conflicts': 'libreadline-common, libreadline5 (<< 5.0-11)',
                     'Description': 'GNU readline and history libraries, common files\n'
                                    ' The GNU readline library aids in the consistency of user '
                                    'interface\n'
                                    ' across discrete programs that need to provide a command '
                                    'line\n'
                                    ' interface.\n'
                                    ' .\n'
                                    ' The GNU history library provides a consistent user interface '
                                    'for\n'
                                    ' recalling lines of previously typed input.',
                     'Essential': 'no',
                     'Homepage': 'https://tiswww.case.edu/php/chet/readline/rltop.html',
                     'Installed-Size': '89',
                     'Maintainer': 'Matthias Klose <doko@debian.org>',
                     'Multi-Arch': 'foreign',
                     'Priority': 'optional',
                     'Protected': 'no',
                     'Replaces': 'libreadline-common, libreadline4 (<< 4.3-16), libreadline5 (<< '
                                 '5.0-11)',
                     'Section': 'utils',
                     'Source': 'readline',
                     'Status': 'install ok installed',
                     'Suggests': 'readline-doc',
                     'Summary': 'GNU readline and history libraries, common files',
                     'Version': '8.2-6'},
 'reportbug': {'Architecture': 'all',
               'Conffiles': ' /etc/reportbug.conf 705322b9a62d3b68f7edde9beeb31522',
               'Depends': 'apt, python3-reportbug (= 13.2.0), sensible-utils, python3:any',
               'Description': 'reports bugs in the Debian distribution\n'
                              ' reportbug is a tool designed to make the reporting of bugs in '
                              'Debian\n'
                              ' and derived distributions relatively painless.  Its features '
                              'include:\n'
                              ' .\n'
                              '  * Integration with many mail user agents.\n'
                              '  * Access to outstanding bug reports to make it easier to '
                              'identify\n'
                              '    whether problems have already been reported.\n'
                              '  * Automatic checking for newer versions of packages.\n'
                              '  * Optional automatic verification of integrity of packages via '
                              'debsums.\n'
                              '  * Support for following-up on outstanding reports.\n'
                              '  * Optional PGP/GnuPG integration.\n'
                              ' .\n'
                              ' Bug reporting in Debian relies on email; reportbug can use a '
                              'local\n'
                              ' mail transport agent (like exim or sendmail), submit directly '
                              'through\n'
                              ' an external mail server, or pass messages to an installed mail '
                              'user\n'
                              ' agent (e.g., mutt) for submission.\n'
                              ' .\n'
                              ' This package also includes the "querybts" script for browsing the\n'
                              ' Debian bug tracking system.',
               'Essential': 'no',
               'Installed-Size': '191',
               'Maintainer': 'Reportbug Maintainers <debian-reportbug@lists.debian.org>',
               'Multi-Arch': 'no',
               'Priority': 'standard',
               'Protected': 'no',
               'Section': 'utils',
               'Status': 'install ok installed',
               'Suggests': 'claws-mail (>= 3.8.0), debconf, debsums (>= 2.0.47), default-mta | '
                           'postfix | exim4 | mail-transport-agent, dlocate, emacs-bin-common, '
                           'file (>> 1.30), gnupg | pgp, python3-urwid, reportbug-gtk (= 13.2.0), '
                           'xdg-utils',
               'Summary': 'reports bugs in the Debian distribution',
               'Version': '13.2.0'},
 'rsync': {'Architecture': 'amd64',
           'Conffiles': ' /etc/default/rsync b8fd9efa75e2bda2583b0d7c0892a073\n'
                        ' /etc/init.d/rsync 59aa13cd1a70ff254a2991ad0c522ea5',
           'Depends': 'libacl1 (>= 2.2.23), libc6 (>= 2.38), liblz4-1 (>= 0.0~r130), libpopt0 (>= '
                      '1.14), libssl3t64 (>= 3.0.0), libxxhash0 (>= 0.8.0), libzstd1 (>= 1.5.5), '
                      'zlib1g (>= 1:1.1.4)',
           'Description': 'fast, versatile, remote (and local) file-copying tool\n'
                          ' rsync is a fast and versatile file-copying tool which can copy '
                          'locally\n'
                          ' and to/from a remote host. It offers many options to control its '
                          'behavior,\n'
                          ' and its remote-update protocol can minimize network traffic to make\n'
                          ' transferring updates between machines fast and efficient.\n'
                          ' .\n'
                          ' It is widely used for backups and mirroring and as an improved copy\n'
                          ' command for everyday use.\n'
                          ' .\n'
                          ' This package provides both the rsync command line tool and optional\n'
                          ' daemon functionality.',
           'Essential': 'no',
           'Homepage': 'https://rsync.samba.org/',
           'Installed-Size': '955',
           'Maintainer': 'Samuel Henrique <samueloph@debian.org>',
           'Multi-Arch': 'foreign',
           'Pre-Depends': 'init-system-helpers (>= 1.54~)',
           'Priority': 'optional',
           'Protected': 'no',
           'Section': 'net',
           'Status': 'install ok installed',
           'Suggests': 'openssh-client, openssh-server, python3, python3-braceexpand',
           'Summary': 'fast, versatile, remote (and local) file-copying tool',
           'Version': '3.5.0+ds1-0+deb13u2'},
 'rsyslog': {'Architecture': 'amd64',
             'Conffiles': ' /etc/logcheck/ignore.d.server/rsyslog '
                          '7611318f22297810bc84657d598136c9\n'
                          ' /etc/logrotate.d/rsyslog 3f26282ac0106961634fe4efb9edc3f4\n'
                          ' /etc/rsyslog.conf b71ef62df5c0fe31ee99be6581cb1810',
             'Conflicts': 'linux-kernel-log-daemon, system-log-daemon',
             'Depends': 'libc6 (>= 2.38), libestr0 (>= 0.1.9), libfastjson4 (>= 0.99.8), '
                        'liblognorm5 (>= 2.0.3), libsystemd0 (>= 246), libuuid1 (>= 2.16), '
                        'libzstd1 (>= 1.5.5), zlib1g (>= 1:1.1.4)',
             'Description': 'reliable system and kernel logging daemon\n'
                            ' Rsyslog is a multi-threaded implementation of syslogd (a system '
                            'utility\n'
                            ' providing support for message logging), with features that include:\n'
                            '  * reliable syslog over TCP, SSL/TLS and RELP\n'
                            '  * on-demand disk buffering\n'
                            '  * email alerting\n'
                            '  * writing to MySQL or PostgreSQL databases (via separate output '
                            'plugins)\n'
                            '  * permitted sender lists\n'
                            '  * filtering on any part of the syslog message\n'
                            '  * on-the-wire message compression\n'
                            '  * fine-grained output format control\n'
                            '  * failover to backup destinations\n'
                            '  * enterprise-class encrypted syslog relaying\n'
                            ' .\n'
                            ' It is the default syslogd on Debian systems.',
             'Essential': 'no',
             'Homepage': 'https://www.rsyslog.com/',
             'Installed-Size': '1999',
             'Maintainer': 'Michael Biebl <biebl@debian.org>',
             'Multi-Arch': 'no',
             'Priority': 'optional',
             'Protected': 'no',
             'Provides': 'linux-kernel-log-daemon, system-log-daemon',
             'Recommends': 'logrotate',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Suggests': 'rsyslog-doc, rsyslog-mysql | rsyslog-pgsql, rsyslog-mongodb, '
                         'rsyslog-elasticsearch, rsyslog-kafka, rsyslog-hiredis, rsyslog-snmp, '
                         'rsyslog-kubernetes, rsyslog-docker, rsyslog-clickhouse, rsyslog-openssl '
                         '| rsyslog-gnutls, rsyslog-gssapi, rsyslog-relp',
             'Summary': 'reliable system and kernel logging daemon',
             'Version': '8.2504.0-1+deb13u2'},
 'runit-helper': {'Architecture': 'all',
                  'Description': 'dh-runit implementation detail\n'
                                 ' runit-helper provides code, which actually perform actions on '
                                 'system\n'
                                 ' users on behalf of dh-runit package. This separation allows '
                                 'packages\n'
                                 " take advantage of improvement or fixes in 'dh-runit' without\n"
                                 ' rebuilding.\n'
                                 ' .\n'
                                 " This package is implementation detail of 'dh-runit'. It should "
                                 'never\n'
                                 ' be installed manually. No assumption about its content can be '
                                 'made.',
                  'Essential': 'no',
                  'Homepage': 'https://salsa.debian.org/debian/dh-runit',
                  'Installed-Size': '21',
                  'Maintainer': 'Lorenzo Puliti <plorenzo@disroot.org>',
                  'Multi-Arch': 'foreign',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'admin',
                  'Source': 'dh-runit',
                  'Status': 'install ok installed',
                  'Summary': 'dh-runit implementation detail',
                  'Version': '2.16.4'},
 'screen': {'Architecture': 'amd64',
            'Conffiles': ' /etc/init.d/screen-cleanup 44ec7824f5ef10df73e92ad064331ea0\n'
                         ' /etc/screenrc 12c245238eb8b653625bba27dc81df6a',
            'Depends': 'libc6 (>= 2.38), libcrypt1 (>= 1:4.1.0), libpam0g (>= 0.99.7.1), libtinfo6 '
                       '(>= 6), debianutils (>= 5.3-1~)',
            'Description': 'terminal multiplexer with VT100/ANSI terminal emulation\n'
                           ' GNU Screen is a terminal multiplexer that runs several separate '
                           '"screens" on\n'
                           ' a single physical character-based terminal. Each virtual terminal '
                           'emulates a\n'
                           ' DEC VT100 plus several ANSI X3.64 and ISO 2022 functions. Screen '
                           'sessions\n'
                           ' can be detached and resumed later on a different terminal.\n'
                           ' .\n'
                           ' Screen also supports a whole slew of other features, including '
                           'configurable\n'
                           ' input and output translation, serial port support, configurable '
                           'logging,\n'
                           ' and multi-user support.',
            'Essential': 'no',
            'Homepage': 'https://savannah.gnu.org/projects/screen',
            'Installed-Size': '1009',
            'Maintainer': 'Axel Beckert <abe@debian.org>',
            'Multi-Arch': 'no',
            'Priority': 'standard',
            'Protected': 'no',
            'Section': 'misc',
            'Status': 'install ok installed',
            'Suggests': 'byobu | screenie | iselect (>= 1.4.0-1), ncurses-term',
            'Summary': 'terminal multiplexer with VT100/ANSI terminal emulation',
            'Version': '4.9.1-3'},
 'sed': {'Architecture': 'amd64',
         'Description': 'GNU stream editor for filtering/transforming text\n'
                        ' sed reads the specified files or the standard input if no\n'
                        ' files are specified, makes editing changes according to a\n'
                        ' list of commands, and writes the results to the standard\n'
                        ' output.',
         'Essential': 'yes',
         'Homepage': 'https://www.gnu.org/software/sed/',
         'Installed-Size': '991',
         'Maintainer': 'Clint Adams <clint@debian.org>',
         'Multi-Arch': 'foreign',
         'Pre-Depends': 'libacl1 (>= 2.2.23), libc6 (>= 2.38), libselinux1 (>= 3.1~)',
         'Priority': 'required',
         'Protected': 'no',
         'Section': 'utils',
         'Status': 'install ok installed',
         'Summary': 'GNU stream editor for filtering/transforming text',
         'Version': '4.9-2+deb13u1'},
 'sensible-utils': {'Architecture': 'all',
                    'Description': 'Utilities for sensible alternative selection\n'
                                   ' This package provides a number of small utilities which are '
                                   'used\n'
                                   ' by programs to sensibly select and spawn an appropriate '
                                   'browser,\n'
                                   ' editor, pager, or terminal emulator.\n'
                                   ' .\n'
                                   ' The specific utilities included are: sensible-browser '
                                   'sensible-editor\n'
                                   ' sensible-pager sensible-terminal',
                    'Essential': 'no',
                    'Installed-Size': '63',
                    'Maintainer': 'Anibal Monsalve Salazar <anibal@debian.org>',
                    'Multi-Arch': 'foreign',
                    'Priority': 'required',
                    'Protected': 'no',
                    'Section': 'utils',
                    'Status': 'install ok installed',
                    'Summary': 'Utilities for sensible alternative selection',
                    'Version': '0.0.25'},
 'sgml-base': {'Architecture': 'all',
               'Description': 'SGML infrastructure and SGML catalog file support\n'
                              ' This package creates the SGML infrastructure directories and '
                              'provides\n'
                              ' SGML catalog file support in compliance with the current Debian '
                              'SGML\n'
                              ' Policy draft:\n'
                              ' .\n'
                              '   * infrastructure directories:\n'
                              '      - /etc/sgml\n'
                              '      - /usr/share/sgml/{declaration,dtd,entities,misc,stylesheet}\n'
                              '      - '
                              '/usr/share/local/sgml/{declaration,dtd,entities,misc,stylesheet}\n'
                              ' .\n'
                              '   * update-catalog(8): tool for maintaining the root SGML catalog\n'
                              "     file and the package SGML catalog files in the '/etc/sgml' "
                              'directory.',
               'Essential': 'no',
               'Installed-Size': '65',
               'Maintainer': 'Debian QA Group <packages@qa.debian.org>',
               'Multi-Arch': 'foreign',
               'Priority': 'optional',
               'Protected': 'no',
               'Section': 'text',
               'Status': 'install ok installed',
               'Suggests': 'sgml-base-doc',
               'Summary': 'SGML infrastructure and SGML catalog file support',
               'Version': '1.31+nmu1'},
 'shim-helpers-amd64-signed': {'Architecture': 'amd64',
                               'Breaks': 'shim-signed (<< 1.29)',
                               'Conflicts': 'shim (<< 15+1533136590.3beb971-3~)',
                               'Depends': 'shim-unsigned (>= 16.1-2~deb13u1)',
                               'Description': 'boot loader to chain-load signed boot loaders '
                                              '(signed by Debian)\n'
                                              ' This package provides a minimalist boot loader '
                                              'which allows verifying\n'
                                              ' signatures of other UEFI binaries against either '
                                              'the Secure Boot DB/DBX or\n'
                                              ' against a built-in signature database.  Its '
                                              'purpose is to allow a small,\n'
                                              ' infrequently-changing binary to be signed by the '
                                              'UEFI CA, while allowing\n'
                                              ' an OS distributor to revision their main '
                                              'bootloader independently of the CA.\n'
                                              ' .\n'
                                              ' This package contains the MOK manager and '
                                              'fall-back manager signed by the\n'
                                              ' Debian UEFI CA to be used by shim-signed.',
                               'Essential': 'no',
                               'Installed-Size': '987',
                               'Maintainer': 'Debian EFI team <debian-efi@lists.debian.org>',
                               'Multi-Arch': 'no',
                               'Priority': 'optional',
                               'Protected': 'no',
                               'Replaces': 'shim (<< 15+1533136590.3beb971-3~), shim-signed (<< '
                                           '1.29)',
                               'Section': 'admin',
                               'Status': 'install ok installed',
                               'Summary': 'boot loader to chain-load signed boot loaders (signed '
                                          'by Debian)',
                               'Version': '1+16.1+2~deb13u1'},
 'shim-signed': {'Architecture': 'amd64',
                 'Depends': 'debconf (>= 0.5) | debconf-2.0, mokutil, shim-signed-common (>= '
                            '1.51~1+deb13u1), grub-efi-amd64-bin | systemd-boot, '
                            'shim-helpers-amd64-signed (>= 1+15.8+1), grub2-common (>= 2.06-6) | '
                            'systemd-boot',
                 'Description': 'Secure Boot chain-loading bootloader (Microsoft-signed binary)\n'
                                ' This package provides a minimalist boot loader which allows '
                                'verifying\n'
                                ' signatures of other UEFI binaries against either the Secure Boot '
                                'DB/DBX or\n'
                                ' against a built-in signature database.  Its purpose is to allow '
                                'a small,\n'
                                ' infrequently-changing binary to be signed by the UEFI CA, while '
                                'allowing\n'
                                ' an OS distributor to revision their main bootloader '
                                'independently of the CA.\n'
                                ' .\n'
                                ' This package contains the version of the bootloader binary '
                                'signed by the\n'
                                ' Microsoft UEFI CA(s).',
                 'Essential': 'no',
                 'Installed-Size': '1043',
                 'Maintainer': 'Debian EFI Team <debian-efi@lists.debian.org>',
                 'Multi-Arch': 'same',
                 'Pre-Depends': 'debconf',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Section': 'utils',
                 'Source': 'shim-signed (1.51~1+deb13u1)',
                 'Status': 'install ok installed',
                 'Summary': 'Secure Boot chain-loading bootloader (Microsoft-signed binary)',
                 'Version': '1.51~1+deb13u1+16.1-2~deb13u1'},
 'shim-signed-common': {'Architecture': 'all',
                        'Breaks': 'shim-signed (<< 1.32+15+1533136590.3beb971-5)',
                        'Depends': 'debconf (>= 0.5) | debconf-2.0, mokutil, openssl, kmod',
                        'Description': 'Secure Boot chain-loading bootloader (common helper '
                                       'scripts)\n'
                                       ' This package provides a minimalist boot loader which '
                                       'allows verifying\n'
                                       ' signatures of other UEFI binaries against either the '
                                       'Secure Boot DB/DBX or\n'
                                       ' against a built-in signature database.  Its purpose is to '
                                       'allow a small,\n'
                                       ' infrequently-changing binary to be signed by the UEFI CA, '
                                       'while allowing\n'
                                       ' an OS distributor to revision their main bootloader '
                                       'independently of the CA.\n'
                                       ' .\n'
                                       ' This package contains common helper scripts for all '
                                       'versions of the\n'
                                       ' shim-signed package.',
                        'Essential': 'no',
                        'Installed-Size': '56',
                        'Maintainer': 'Debian EFI Team <debian-efi@lists.debian.org>',
                        'Multi-Arch': 'foreign',
                        'Priority': 'optional',
                        'Protected': 'no',
                        'Replaces': 'shim-signed (<< 1.32+15+1533136590.3beb971-5)',
                        'Section': 'utils',
                        'Source': 'shim-signed (1.51~1+deb13u1)',
                        'Status': 'install ok installed',
                        'Summary': 'Secure Boot chain-loading bootloader (common helper scripts)',
                        'Version': '1.51~1+deb13u1+16.1-2~deb13u1'},
 'shim-unsigned': {'Architecture': 'amd64',
                   'Conflicts': 'shim (<< 15+1533136590.3beb971-3~)',
                   'Description': 'boot loader to chain-load signed boot loaders under Secure '
                                  'Boot\n'
                                  ' This package provides a minimalist boot loader which allows '
                                  'verifying\n'
                                  ' signatures of other UEFI binaries against either the Secure '
                                  'Boot DB/DBX or\n'
                                  ' against a built-in signature database.  Its purpose is to '
                                  'allow a small,\n'
                                  ' infrequently-changing binary to be signed by the UEFI CA, '
                                  'while allowing\n'
                                  ' an OS distributor to revision their main bootloader '
                                  'independently of the CA.',
                   'Essential': 'no',
                   'Installed-Size': '1993',
                   'Maintainer': 'Debian EFI team <debian-efi@lists.debian.org>',
                   'Multi-Arch': 'same',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Replaces': 'shim (<< 15+1533136590.3beb971-3~)',
                   'Section': 'admin',
                   'Source': 'shim',
                   'Status': 'install ok installed',
                   'Summary': 'boot loader to chain-load signed boot loaders under Secure Boot',
                   'Version': '16.1-2~deb13u1'},
 'socat': {'Architecture': 'amd64',
           'Depends': 'libc6 (>= 2.38), libssl3t64 (>= 3.0.0), libwrap0 (>= 7.6-4~)',
           'Description': 'multipurpose relay for bidirectional data transfer\n'
                          ' Socat (for SOcket CAT) establishes two bidirectional byte streams\n'
                          ' and transfers data between them. Data channels may be files, pipes,\n'
                          ' devices (terminal or modem, etc.), or sockets (Unix, IPv4, IPv6, raw,\n'
                          ' UDP, TCP, SSL). It provides forking, logging and tracing, different\n'
                          ' modes for interprocess communication and many more options.\n'
                          ' .\n'
                          ' It can be used, for example, as a TCP relay (one-shot or daemon),\n'
                          ' as an external socksifier, as a shell interface to Unix sockets,\n'
                          ' as an IPv6 relay, as a netcat and rinetd replacement, to redirect\n'
                          ' TCP-oriented programs to a serial line, or to establish a relatively\n'
                          ' secure environment (su and chroot) for running client or server shell\n'
                          ' scripts inside network connections. Socat supports sctp as of 1.7.0.',
           'Essential': 'no',
           'Homepage': 'https://www.dest-unreach.org/socat/',
           'Installed-Size': '1802',
           'Maintainer': 'Laszlo Boszormenyi (GCS) <gcs@debian.org>',
           'Multi-Arch': 'no',
           'Priority': 'optional',
           'Protected': 'no',
           'Section': 'net',
           'Status': 'install ok installed',
           'Summary': 'multipurpose relay for bidirectional data transfer',
           'Version': '1.8.0.3-1+deb13u1'},
 'sqv': {'Architecture': 'amd64',
         'Depends': 'libc6 (>= 2.38), libgcc-s1 (>= 4.2), libgmp10 (>= 2:6.3.0+dfsg), '
                    'libhogweed6t64, libnettle8t64 (>= 3.9~)',
         'Description': 'OpenPGP signature verification program from Sequoia\n'
                        ' sqv is a single-purpose CLI for verifying OpenPGP signatures, designed\n'
                        ' to be used from scripts.\n'
                        ' .\n'
                        ' OpenPGP users looking for the full range of OpenPGP functionality\n'
                        " will usually prefer sq, the Sequoia PGP project's primary CLI, which\n"
                        ' provides a richer signature verification interface and other\n'
                        ' functionality like certificate management.',
         'Essential': 'no',
         'Homepage': 'https://sequoia-pgp.org/',
         'Installed-Size': '1855',
         'Maintainer': 'Debian Rust Maintainers <pkg-rust-maintainers@alioth-lists.debian.net>',
         'Multi-Arch': 'foreign',
         'Priority': 'optional',
         'Protected': 'no',
         'Section': 'utils',
         'Source': 'rust-sequoia-sqv (1.3.0-3)',
         'Status': 'install ok installed',
         'Summary': 'OpenPGP signature verification program from Sequoia',
         'Version': '1.3.0-3+b2'},
 'ssh-import-id': {'Architecture': 'all',
                   'Conffiles': ' /etc/ssh/ssh_import_id 8bfa390040fbeeae70bec14f2dccaf11',
                   'Depends': 'ca-certificates, openssh-client, python3-requests (>= 1.1.0), '
                              'python3-distro, wget, python3:any',
                   'Description': 'securely retrieve an SSH public key and install it locally\n'
                                  ' This utility will securely contact a public keyserver '
                                  '(Launchpad.net by\n'
                                  ' default, but Github.com is also supported), retrieve one or '
                                  "more user's\n"
                                  " public keys, and append these to the current user's "
                                  '~/.ssh/authorized_keys\n'
                                  ' file.',
                   'Essential': 'no',
                   'Homepage': 'https://launchpad.net/ssh-import-id',
                   'Installed-Size': '48',
                   'Maintainer': 'Andrew Starr-Bochicchio <asb@debian.org>',
                   'Multi-Arch': 'no',
                   'Priority': 'optional',
                   'Protected': 'no',
                   'Recommends': 'openssh-server',
                   'Section': 'misc',
                   'Status': 'install ok installed',
                   'Summary': 'securely retrieve an SSH public key and install it locally',
                   'Version': '5.10-3'},
 'sudo': {'Architecture': 'amd64',
          'Conffiles': ' /etc/init.d/sudo 4fd40c92739a3bb2242df7cc6af126df\n'
                       ' /etc/pam.d/sudo 7fa5090826481c517f23faa1e21c77a8\n'
                       ' /etc/pam.d/sudo-i 95199b1f3d5a60bcf98058d9f8b70e70\n'
                       ' /etc/sudo.conf b802577e70ce0df065aa94feb3d0566f\n'
                       ' /etc/sudo_logsrvd.conf ad0ba586da300ae3ba46312ad744a6e2\n'
                       ' /etc/sudoers da8bee36494c904ba767f0dd58920878\n'
                       ' /etc/sudoers.d/README bb1eba13940f331e91cfb9294d86a04f',
          'Conflicts': 'sudo-ldap',
          'Depends': 'libapparmor1 (>= 2.7.0~beta1+bzr1772), libaudit1 (>= 1:2.2.1), libc6 (>= '
                     '2.38), libpam0g (>= 0.99.7.1), libselinux1 (>= 3.1~), libssl3t64 (>= 3.0.0), '
                     'zlib1g (>= 1:1.2.0.2), libpam-modules',
          'Description': 'Provide limited super user privileges to specific users\n'
                         ' Sudo is a program designed to allow a sysadmin to give limited root\n'
                         ' privileges to users and log root activity.  The basic philosophy is to '
                         'give\n'
                         ' as few privileges as possible but still allow people to get their work '
                         'done.\n'
                         ' .\n'
                         ' This version is built with minimal shared library dependencies, use '
                         'the\n'
                         ' sudo-ldap package instead if you need LDAP support for sudoers.',
          'Essential': 'no',
          'Homepage': 'https://www.sudo.ws/',
          'Installed-Size': '6709',
          'Maintainer': 'Debian Sudo Maintainers <sudo@packages.debian.org>',
          'Multi-Arch': 'foreign',
          'Pre-Depends': 'init-system-helpers (>= 1.54~)',
          'Priority': 'optional',
          'Protected': 'no',
          'Replaces': 'sudo-ldap',
          'Section': 'admin',
          'Status': 'install ok installed',
          'Summary': 'Provide limited super user privileges to specific users',
          'Version': '1.9.16p2-3+deb13u5'},
 'systemd': {'Architecture': 'amd64',
             'Breaks': 'dracut-core (<< 102-2~), less (<< 563), sicherboot (<< 0.1.6)',
             'Conffiles': ' /etc/security/limits.d/10-coredump-debian.conf '
                          'bb509d1c69a68c82ecdcd22c9b1c7d04\n'
                          ' /etc/systemd/journald.conf 226f112ac6367d270670e2c2dd9471d7\n'
                          ' /etc/systemd/logind.conf 2f26319b0e390d5ddd383d04ced8ea00\n'
                          ' /etc/systemd/networkd.conf c8ffe444e15b1f9e8be31e54a6eaf800\n'
                          ' /etc/systemd/pstore.conf 8086c035fbf3bde72f2339a6ee50d2a4\n'
                          ' /etc/systemd/sleep.conf 894f85ddfb666958fad7b7217b7f48c2\n'
                          ' /etc/systemd/system.conf 9c032a82b936a8513e74296bf491a538\n'
                          ' /etc/systemd/user.conf c13845a7cbc3e115e4c23949a3e2b917',
             'Conflicts': 'consolekit, libpam-ck-connector, opensysusers (<< 0.7.3-4.1~), '
                          'systemd-shim',
             'Depends': 'libacl1 (>= 2.2.23), libapparmor1 (>= 2.13), libc6 (>= 2.41), libmount1 '
                        '(>= 2.30), libpam0g (>= 0.99.7.1), libseccomp2 (>= 2.3.1), libselinux1 '
                        '(>= 3.1~), libssl3t64 (>= 3.4.0), libsystemd0 (= 257.13-1~deb13u1), mount',
             'Description': 'system and service manager\n'
                            ' systemd is a system and service manager for Linux. It provides '
                            'aggressive\n'
                            ' parallelization capabilities, uses socket and D-Bus activation for '
                            'starting\n'
                            ' services, offers on-demand starting of daemons, keeps track of '
                            'processes using\n'
                            ' Linux control groups, maintains mount and automount points and '
                            'implements an\n'
                            ' elaborate transactional dependency-based service control logic.\n'
                            ' .\n'
                            ' Installing the systemd package will not switch your init system '
                            'unless you\n'
                            ' boot with init=/lib/systemd/systemd or install systemd-sysv in '
                            'addition.',
             'Essential': 'no',
             'Homepage': 'https://systemd.io',
             'Installed-Size': '9944',
             'Maintainer': 'Debian systemd Maintainers '
                           '<pkg-systemd-maintainers@lists.alioth.debian.org>',
             'Multi-Arch': 'foreign',
             'Pre-Depends': 'libc6 (>= 2.38), libsystemd-shared (= 257.13-1~deb13u1)',
             'Priority': 'important',
             'Protected': 'no',
             'Provides': 'systemd-sysusers (= 257.13-1~deb13u1), systemd-tmpfiles (= '
                         '257.13-1~deb13u1)',
             'Recommends': 'default-dbus-system-bus | dbus-system-bus, linux-sysctl-defaults, '
                           'systemd-timesyncd | time-daemon, systemd-cryptsetup',
             'Section': 'admin',
             'Status': 'install ok installed',
             'Suggests': 'systemd-container, systemd-homed, systemd-userdbd, systemd-boot, '
                         'systemd-resolved, systemd-repart, libtss2-tcti-device0, polkitd',
             'Summary': 'system and service manager',
             'Version': '257.13-1~deb13u1'},
 'systemd-resolved': {'Architecture': 'amd64',
                      'Conffiles': ' /etc/systemd/resolved.conf c056212e9cddc090a567d691d727502d',
                      'Conflicts': 'resolvconf, systemd (<< 257.4-4~)',
                      'Depends': 'libc6 (>= 2.39), libssl3t64 (>= 3.0.0), libsystemd-shared (= '
                                 '257.13-1~deb13u1), systemd (= 257.13-1~deb13u1), '
                                 'default-dbus-system-bus | dbus-system-bus',
                      'Description': 'systemd DNS resolver\n'
                                     " This package provides systemd's DNS resolver and the "
                                     'command line tool to\n'
                                     ' manage it.\n'
                                     ' .\n'
                                     ' Installing this package automatically overwrites '
                                     '/etc/resolv.conf and switches\n'
                                     ' it to be managed by systemd-resolved.',
                      'Essential': 'no',
                      'Homepage': 'https://systemd.io',
                      'Installed-Size': '916',
                      'Maintainer': 'Debian systemd Maintainers '
                                    '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                      'Multi-Arch': 'foreign',
                      'Priority': 'optional',
                      'Protected': 'no',
                      'Provides': 'resolvconf',
                      'Recommends': 'libnss-myhostname, libnss-resolve, libidn2-0',
                      'Replaces': 'resolvconf',
                      'Section': 'admin',
                      'Source': 'systemd',
                      'Status': 'install ok installed',
                      'Suggests': 'polkitd',
                      'Summary': 'systemd DNS resolver',
                      'Version': '257.13-1~deb13u1'},
 'systemd-sysv': {'Architecture': 'amd64',
                  'Conflicts': 'bfh-container (<< 20211009-22~), file-rc, initscripts, insserv, '
                               'molly-guard (<< 0.8.2~), orphan-sysvinit-scripts, '
                               'progress-linux-container (<< 20221002-11~), startpar, '
                               'systemd-shim, sysv-rc, sysvinit-core',
                  'Depends': 'systemd (= 257.13-1~deb13u1)',
                  'Description': 'system and service manager - SysV compatibility symlinks\n'
                                 ' This package provides manual pages and compatibility symlinks '
                                 'needed for\n'
                                 ' systemd to replace sysvinit.\n'
                                 ' .\n'
                                 ' Installing systemd-sysv will overwrite /sbin/init with a '
                                 'symlink to systemd.',
                  'Essential': 'no',
                  'Homepage': 'https://systemd.io',
                  'Installed-Size': '97',
                  'Maintainer': 'Debian systemd Maintainers '
                                '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                  'Multi-Arch': 'foreign',
                  'Pre-Depends': 'systemd',
                  'Priority': 'important',
                  'Protected': 'yes',
                  'Recommends': 'libpam-systemd, libnss-systemd',
                  'Replaces': 'sysvinit-core',
                  'Section': 'admin',
                  'Source': 'systemd',
                  'Status': 'install ok installed',
                  'Summary': 'system and service manager - SysV compatibility symlinks',
                  'Version': '257.13-1~deb13u1'},
 'systemd-timesyncd': {'Architecture': 'amd64',
                       'Conffiles': ' /etc/dhcp/dhclient-exit-hooks.d/timesyncd '
                                    '1f941d2a11991ff151fe74064f2b5cf4\n'
                                    ' /etc/systemd/timesyncd.conf bd00db81a9f876df90e9d5c94b9ca2e7',
                       'Conflicts': 'systemd (<< 256.2-2~), time-daemon',
                       'Depends': 'libc6 (>= 2.34), libsystemd-shared (= 257.13-1~deb13u1), '
                                  'systemd',
                       'Description': 'minimalistic service to synchronize local time with NTP '
                                      'servers\n'
                                      ' The package contains the systemd-timesyncd system service '
                                      'that may be used to\n'
                                      ' synchronize the local system clock with a remote Network '
                                      'Time Protocol server.',
                       'Essential': 'no',
                       'Homepage': 'https://systemd.io',
                       'Installed-Size': '203',
                       'Maintainer': 'Debian systemd Maintainers '
                                     '<pkg-systemd-maintainers@lists.alioth.debian.org>',
                       'Multi-Arch': 'foreign',
                       'Priority': 'standard',
                       'Protected': 'no',
                       'Provides': 'time-daemon',
                       'Replaces': 'time-daemon',
                       'Section': 'admin',
                       'Source': 'systemd',
                       'Status': 'install ok installed',
                       'Summary': 'minimalistic service to synchronize local time with NTP servers',
                       'Version': '257.13-1~deb13u1'},
 'sysvinit-utils': {'Architecture': 'amd64',
                    'Conflicts': 'lsb-base (<< 11.3~)',
                    'Depends': 'libc6 (>= 2.38)',
                    'Description': 'System-V-like utilities\n'
                                   ' This package contains the important System-V-like utilities.\n'
                                   ' .\n'
                                   ' Specifically, this package includes:\n'
                                   ' init-d-script, fstab-decode, killall5, pidof\n'
                                   ' .\n'
                                   ' It also contains the library scripts sourced by init-d-script '
                                   'and other\n'
                                   ' initscripts that were formerly in lsb-base.',
                    'Essential': 'yes',
                    'Homepage': 'https://github.com/slicer69/sysvinit',
                    'Installed-Size': '104',
                    'Maintainer': 'Debian sysvinit maintainers '
                                  '<debian-init-diversity@chiark.greenend.org.uk>',
                    'Multi-Arch': 'foreign',
                    'Priority': 'required',
                    'Protected': 'no',
                    'Provides': 'lsb-base (= 11.1.0)',
                    'Replaces': 'lsb-base',
                    'Section': 'admin',
                    'Source': 'sysvinit',
                    'Status': 'install ok installed',
                    'Summary': 'System-V-like utilities',
                    'Version': '3.14-4'},
 'tar': {'Architecture': 'amd64',
         'Breaks': 'dpkg-dev (<< 1.14.26)',
         'Conflicts': 'cpio (<= 2.4.2-38)',
         'Description': 'GNU version of the tar archiving utility\n'
                        ' Tar is a program for packaging a set of files as a single archive in '
                        'tar\n'
                        ' format.  The function it performs is conceptually similar to cpio, and '
                        'to\n'
                        ' things like PKZIP in the DOS world.  It is heavily used by the Debian '
                        'package\n'
                        ' management system, and is useful for performing system backups and '
                        'exchanging\n'
                        ' sets of files with others.',
         'Essential': 'yes',
         'Homepage': 'https://www.gnu.org/software/tar/',
         'Installed-Size': '3085',
         'Maintainer': 'Janos Lenart <ocsi@debian.org>',
         'Multi-Arch': 'foreign',
         'Pre-Depends': 'libacl1 (>= 2.2.23), libc6 (>= 2.38), libselinux1 (>= 3.1~)',
         'Priority': 'required',
         'Protected': 'no',
         'Replaces': 'cpio (<< 2.4.2-39)',
         'Section': 'utils',
         'Status': 'install ok installed',
         'Suggests': 'bzip2, ncompress, xz-utils, tar-scripts, tar-doc',
         'Summary': 'GNU version of the tar archiving utility',
         'Version': '1.35+dfsg-3.1'},
 'tcpdump': {'Architecture': 'amd64',
             'Breaks': 'apparmor-profiles-extra (<< 1.12~)',
             'Conffiles': ' /etc/apparmor.d/usr.bin.tcpdump 88089d95eec8c04e0a827f3d1309d30a',
             'Depends': 'adduser, libc6 (>= 2.38), libpcap0.8t64 (>= 1.9.1), libssl3t64 (>= 3.0.0)',
             'Description': 'command-line network traffic analyzer\n'
                            ' This program allows you to dump the traffic on a network. tcpdump\n'
                            ' is able to examine IPv4, ICMPv4, IPv6, ICMPv6, UDP, TCP, SNMP, AFS\n'
                            ' BGP, RIP, PIM, DVMRP, IGMP, SMB, OSPF, NFS and many other packet\n'
                            ' types.\n'
                            ' .\n'
                            ' It can be used to print out the headers of packets on a network\n'
                            ' interface, filter packets that match a certain expression. You can\n'
                            ' use this tool to track down network problems, to detect attacks\n'
                            ' or to monitor network activities.',
             'Essential': 'no',
             'Homepage': 'https://www.tcpdump.org/',
             'Installed-Size': '1343',
             'Maintainer': 'Debian Security Tools <team+pkg-security@tracker.debian.org>',
             'Multi-Arch': 'foreign',
             'Priority': 'optional',
             'Protected': 'no',
             'Replaces': 'apparmor-profiles-extra (<< 1.12~)',
             'Section': 'net',
             'Status': 'install ok installed',
             'Suggests': 'apparmor (>= 2.3)',
             'Summary': 'command-line network traffic analyzer',
             'Version': '4.99.5-2'},
 'traceroute': {'Architecture': 'amd64',
                'Depends': 'libc6 (>= 2.38)',
                'Description': 'Traces the route taken by packets over an IPv4/IPv6 network\n'
                               ' The traceroute utility displays the route used by IP packets on '
                               'their way to a\n'
                               ' specified network (or Internet) host. Traceroute displays the IP '
                               'number and\n'
                               ' host name (if possible) of the machines along the route taken by '
                               'the packets.\n'
                               " Traceroute is used as a network debugging tool. If you're having "
                               'network\n'
                               ' connectivity problems, traceroute will show you where the trouble '
                               'is coming\n'
                               ' from along the route.\n'
                               ' .\n'
                               ' Install traceroute if you need a tool for diagnosing network '
                               'connectivity\n'
                               ' problems.',
                'Essential': 'no',
                'Homepage': 'https://traceroute.sourceforge.net/',
                'Installed-Size': '160',
                'Maintainer': 'Laszlo Boszormenyi (GCS) <gcs@debian.org>',
                'Multi-Arch': 'no',
                'Priority': 'important',
                'Protected': 'no',
                'Section': 'net',
                'Status': 'install ok installed',
                'Summary': 'Traces the route taken by packets over an IPv4/IPv6 network',
                'Version': '1:2.1.6-1'},
 'tzdata': {'Architecture': 'all',
            'Breaks': 'tzdata-legacy (= 2023c-8), tzdata-legacy (= 2023c-9)',
            'Depends': 'debconf (>= 0.5) | debconf-2.0',
            'Description': 'time zone and daylight-saving time data\n'
                           ' This package contains data required for the implementation of\n'
                           ' standard local time for many representative locations around the\n'
                           ' globe. It is updated periodically to reflect changes made by\n'
                           ' political bodies to time zone boundaries, UTC offsets, and\n'
                           ' daylight-saving rules.',
            'Essential': 'no',
            'Homepage': 'https://www.iana.org/time-zones',
            'Installed-Size': '1360',
            'Maintainer': 'GNU Libc Maintainers <debian-glibc@lists.debian.org>',
            'Multi-Arch': 'foreign',
            'Priority': 'required',
            'Protected': 'no',
            'Provides': 'tzdata-trixie',
            'Replaces': 'tzdata-legacy (= 2023c-8), tzdata-legacy (= 2023c-9)',
            'Section': 'localization',
            'Status': 'install ok installed',
            'Summary': 'time zone and daylight-saving time data',
            'Version': '2026f-0+deb13u1'},
 'ucf': {'Architecture': 'all',
         'Conffiles': ' /etc/ucf.conf 80d388cee26f58a54338acfd8e708c7e',
         'Depends': 'debconf (>= 0.5) | debconf-2.0, libtext-wrapi18n-perl, procps, sensible-utils',
         'Description': 'Update Configuration File(s): preserve user changes to config files\n'
                        ' Debian policy mandates that user changes to configuration files must be\n'
                        ' preserved during package upgrades. The easy way to achieve this '
                        'behavior\n'
                        " is to make the configuration file a 'conffile', in which case dpkg\n"
                        ' handles the file specially during upgrades, prompting the user as\n'
                        ' needed.\n'
                        ' .\n'
                        ' This is appropriate only if it is possible to distribute a default\n'
                        ' version that will work for most installations, although some system\n'
                        ' administrators may choose to modify it. This implies that the\n'
                        ' default version will be part of the package distribution, and must\n'
                        ' not be modified by the maintainer scripts during installation (or at\n'
                        ' any other time).\n'
                        ' .\n'
                        ' This script attempts to provide conffile-like handling for files that\n'
                        ' may not be labelled conffiles, and are not shipped in a Debian package,\n'
                        ' but handled by the postinst instead. This script allows one to\n'
                        ' maintain files in /etc, preserving user changes and in general\n'
                        ' offering the same facilities while upgrading that dpkg normally\n'
                        " provides for 'conffiles'.\n"
                        ' .\n'
                        ' Additionally, this script provides facilities for transitioning a\n'
                        ' file that had not been provided with conffile-like protection to come\n'
                        ' under this schema, and attempts to minimize questions asked at\n'
                        ' installation time. Indeed, the transitioning facility is better than '
                        'the\n'
                        ' one offered by dpkg while transitioning a file from a non-conffile to\n'
                        ' conffile status.',
         'Essential': 'no',
         'Installed-Size': '148',
         'Maintainer': 'Mark Hindley <leepen@debian.org>',
         'Multi-Arch': 'foreign',
         'Priority': 'standard',
         'Protected': 'no',
         'Section': 'utils',
         'Status': 'install ok installed',
         'Summary': 'Update Configuration File(s): preserve user changes to config files',
         'Version': '3.0052'},
 'udev': {'Architecture': 'amd64',
          'Breaks': 'systemd (<< 257.13-1~deb13u1)',
          'Conffiles': ' /etc/udev/iocost.conf fad2a2c4c34d796b6802bc62c19cc4ae\n'
                       ' /etc/udev/udev.conf bf60be80a4cc51271a1618edf5a6d66f',
          'Conflicts': 'systemd (<< 255~rc1-4~)',
          'Depends': 'libblkid1 (>= 2.37.2), libc6 (>= 2.38), libsystemd-shared (= '
                     '257.13-1~deb13u1), systemd | systemd-standalone-sysusers | systemd-sysusers, '
                     'libkmod2, libudev1 (= 257.13-1~deb13u1)',
          'Description': '/dev/ and hotplug management daemon\n'
                         ' udev is a daemon which dynamically creates and removes device nodes '
                         'from\n'
                         ' /dev/, handles hotplug events and loads drivers at boot time.',
          'Essential': 'no',
          'Homepage': 'https://systemd.io',
          'Installed-Size': '10236',
          'Maintainer': 'Debian systemd Maintainers '
                        '<pkg-systemd-maintainers@lists.alioth.debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'important',
          'Protected': 'no',
          'Replaces': 'systemd (<< 255~rc1-4~)',
          'Section': 'admin',
          'Source': 'systemd',
          'Status': 'install ok installed',
          'Summary': '/dev/ and hotplug management daemon',
          'Version': '257.13-1~deb13u1'},
 'unattended-upgrades': {'Architecture': 'all',
                         'Conffiles': ' /etc/init.d/unattended-upgrades '
                                      '290829a5efc55b7c435de0bb769f217b\n'
                                      ' /etc/kernel/postinst.d/unattended-upgrades '
                                      '21f0ac567d9738d1a017fc16e0150a35\n'
                                      ' /etc/logrotate.d/unattended-upgrades '
                                      'e45049ee847f069a99e3e6ec39155d4a\n'
                                      ' /etc/pm/sleep.d/10_unattended-upgrades-hibernate '
                                      '0f5d54aa2dd322c805c90e409fc2724a\n'
                                      ' /etc/update-motd.d/92-unattended-upgrades '
                                      'afa7546d3fe561e1f5783f7b9cf72096',
                         'Depends': 'debconf (>= 0.5) | debconf-2.0, debconf, python3, python3-apt '
                                    '(>= 1.9.6~), python3-dbus, python3-distro-info, ucf, '
                                    'lsb-release, lsb-base, xz-utils',
                         'Description': 'automatic installation of security upgrades\n'
                                        ' This package can download and install security upgrades '
                                        'automatically\n'
                                        ' and unattended, taking care to only install packages '
                                        'from the\n'
                                        ' configured APT source, and checking for dpkg prompts '
                                        'about\n'
                                        ' configuration file changes.\n'
                                        ' .\n'
                                        ' This script is the backend for the '
                                        'APT::Periodic::Unattended-Upgrade\n'
                                        ' option.',
                         'Essential': 'no',
                         'Installed-Size': '317',
                         'Maintainer': 'Michael Vogt <mvo@debian.org>',
                         'Multi-Arch': 'no',
                         'Priority': 'optional',
                         'Protected': 'no',
                         'Recommends': 'systemd-sysv | cron | cron-daemon | anacron',
                         'Section': 'admin',
                         'Status': 'install ok installed',
                         'Suggests': 'bsd-mailx, default-mta | mail-transport-agent, needrestart, '
                                     'powermgmt-base, python3-gi',
                         'Summary': 'automatic installation of security upgrades',
                         'Version': '2.12'},
 'util-linux': {'Architecture': 'amd64',
                'Conffiles': ' /etc/pam.d/runuser b8b44b045259525e0fae9e38fdb2aeeb\n'
                             ' /etc/pam.d/runuser-l 2106ea05877e8913f34b2c77fa02be45\n'
                             ' /etc/pam.d/su 60fbbe65c90d741bc0d380543cefe8af\n'
                             ' /etc/pam.d/su-l 756fef5687fecc0d986e5951427b0c4f',
                'Conflicts': 'hardlink',
                'Description': 'miscellaneous system utilities\n'
                               ' This package contains a number of important utilities, most of '
                               'which\n'
                               ' are oriented towards maintenance of your system. Some of the '
                               'more\n'
                               ' important utilities included in this package allow you to view '
                               'kernel\n'
                               ' messages, create new filesystems, view block device information,\n'
                               ' interface with real time clock, etc.',
                'Essential': 'yes',
                'Homepage': 'https://github.com/util-linux/util-linux',
                'Installed-Size': '4986',
                'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
                'Multi-Arch': 'foreign',
                'Pre-Depends': 'libpam-modules, libpam-runtime, libblkid1 (= 2.41.5-0+deb13u1), '
                               'libc6 (>= 2.41), libcap-ng0 (>= 0.7.9), libcrypt1 (>= 1:4.1.0), '
                               'liblastlog2-2 (= 2.41.5-0+deb13u1), libmount1 (= '
                               '2.41.5-0+deb13u1), libpam0g (>= 0.99.7.1), libselinux1 (>= 3.1~), '
                               'libsmartcols1 (= 2.41.5-0+deb13u1), libsystemd0, libtinfo6 (>= 6), '
                               'libudev1 (>= 183), libuuid1 (= 2.41.5-0+deb13u1)',
                'Priority': 'required',
                'Protected': 'no',
                'Provides': 'hardlink',
                'Recommends': 'sensible-utils',
                'Replaces': 'hardlink',
                'Section': 'utils',
                'Status': 'install ok installed',
                'Suggests': 'dosfstools, kbd, util-linux-extra, util-linux-locales, wtmpdb',
                'Summary': 'miscellaneous system utilities',
                'Version': '2.41.5-0+deb13u1'},
 'util-linux-extra': {'Architecture': 'amd64',
                      'Breaks': 'initscripts (<< 3.08-2~), util-linux (<< 2.40.4-4~)',
                      'Depends': 'libaudit1 (>= 1:2.2.1), libc6 (>= 2.38), libsmartcols1 (= '
                                 '2.41.5-0+deb13u1), zlib1g (>= 1:1.1.4)',
                      'Description': 'interactive login tools\n'
                                     ' Tools commonly found on systems where humans login '
                                     'interactively,\n'
                                     ' or are needed with non-standard system configurations.',
                      'Essential': 'no',
                      'Homepage': 'https://github.com/util-linux/util-linux',
                      'Installed-Size': '1402',
                      'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
                      'Multi-Arch': 'foreign',
                      'Priority': 'standard',
                      'Protected': 'no',
                      'Replaces': 'util-linux (<< 2.40.4-4~)',
                      'Section': 'utils',
                      'Source': 'util-linux',
                      'Status': 'install ok installed',
                      'Summary': 'interactive login tools',
                      'Version': '2.41.5-0+deb13u1'},
 'uuid-runtime': {'Architecture': 'amd64',
                  'Conffiles': ' /etc/init.d/uuidd 72734842b2a488f116230d6686e84767',
                  'Depends': 'adduser, systemd | systemd-standalone-sysusers | systemd-sysusers, '
                             'libc6 (>= 2.38), libsmartcols1 (= 2.41.5-0+deb13u1), libsystemd0, '
                             'libuuid1 (= 2.41.5-0+deb13u1)',
                  'Description': 'runtime components for the Universally Unique ID library\n'
                                 ' The libuuid library generates and parses 128-bit Universally '
                                 'Unique\n'
                                 ' IDs (UUIDs). A UUID is an identifier that is unique within the '
                                 'space\n'
                                 ' of all such identifiers across both space and time. It can be '
                                 'used for\n'
                                 ' multiple purposes, from tagging objects with an extremely short '
                                 'lifetime\n'
                                 ' to reliably identifying very persistent objects across a '
                                 'network.\n'
                                 ' .\n'
                                 ' See RFC 4122 for more information.\n'
                                 ' .\n'
                                 ' This package contains the uuidgen program and the uuidd '
                                 'daemon.\n'
                                 ' .\n'
                                 ' The uuidd daemon is used to generate UUIDs, especially '
                                 'time-based\n'
                                 ' UUIDs, in a secure and guaranteed-unique fashion, even in the '
                                 'face of\n'
                                 ' large numbers of threads trying to grab UUIDs running on '
                                 'different CPUs.\n'
                                 ' It is used by libuuid as well as the uuidgen program.',
                  'Essential': 'no',
                  'Homepage': 'https://github.com/util-linux/util-linux',
                  'Installed-Size': '218',
                  'Maintainer': 'Chris Hofstaedtler <zeha@debian.org>',
                  'Multi-Arch': 'foreign',
                  'Pre-Depends': 'libuuid1, init-system-helpers (>= 1.54~)',
                  'Priority': 'optional',
                  'Protected': 'no',
                  'Section': 'utils',
                  'Source': 'util-linux',
                  'Status': 'install ok installed',
                  'Summary': 'runtime components for the Universally Unique ID library',
                  'Version': '2.41.5-0+deb13u1'},
 'vim': {'Architecture': 'amd64',
         'Depends': 'vim-common (= 2:9.1.1230-2+deb13u2), vim-runtime (= 2:9.1.1230-2+deb13u2), '
                    'libacl1 (>= 2.2.23), libc6 (>= 2.38), libgpm2 (>= 1.20.7), libselinux1 (>= '
                    '3.1~), libsodium23 (>= 1.0.14), libtinfo6 (>= 6)',
         'Description': 'Vi IMproved - enhanced vi editor\n'
                        ' Vim is an almost compatible version of the UNIX editor Vi.\n'
                        ' .\n'
                        ' Many new features have been added: multi level undo, syntax\n'
                        ' highlighting, command line history, on-line help, filename\n'
                        ' completion, block operations, folding, Unicode support, etc.\n'
                        ' .\n'
                        ' This package contains a version of vim compiled with a rather\n'
                        ' standard set of features.  This package does not provide a GUI\n'
                        ' version of Vim.  See the other vim-* packages if you need more\n'
                        ' (or less).',
         'Essential': 'no',
         'Homepage': 'https://www.vim.org/',
         'Installed-Size': '3930',
         'Maintainer': 'Debian Vim Maintainers <team+vim@tracker.debian.org>',
         'Multi-Arch': 'no',
         'Priority': 'optional',
         'Protected': 'no',
         'Provides': 'editor',
         'Section': 'editors',
         'Status': 'install ok installed',
         'Suggests': 'ctags, vim-doc, vim-scripts',
         'Summary': 'Vi IMproved - enhanced vi editor',
         'Version': '2:9.1.1230-2+deb13u2'},
 'vim-common': {'Architecture': 'all',
                'Breaks': 'vim-runtime (<< 2:9.0.1658-1~)',
                'Conffiles': ' /etc/vim/vimrc 268a4e1ec0b630f6b75c83f618229c88',
                'Description': 'Vi IMproved - Common files\n'
                               ' Vim is an almost compatible version of the UNIX editor Vi.\n'
                               ' .\n'
                               ' This package contains files shared by all non GUI-enabled vim '
                               'variants\n'
                               ' available in Debian.  Examples of such shared files are: manpages '
                               'and\n'
                               ' configuration files.',
                'Essential': 'no',
                'Homepage': 'https://www.vim.org/',
                'Installed-Size': '1864',
                'Maintainer': 'Debian Vim Maintainers <team+vim@tracker.debian.org>',
                'Multi-Arch': 'foreign',
                'Priority': 'important',
                'Protected': 'no',
                'Recommends': 'xxd, vim | vim-gtk3 | vim-motif | vim-nox | vim-tiny',
                'Replaces': 'vim-runtime (<< 2:9.0.1658-1~)',
                'Section': 'editors',
                'Source': 'vim',
                'Status': 'install ok installed',
                'Summary': 'Vi IMproved - Common files',
                'Version': '2:9.1.1230-2+deb13u2'},
 'vim-runtime': {'Architecture': 'all',
                 'Breaks': 'vim-tiny (<< 2:9.1.1230-2+deb13u2)',
                 'Description': 'Vi IMproved - Runtime files\n'
                                ' Vim is an almost compatible version of the UNIX editor Vi.\n'
                                ' .\n'
                                ' This package contains vimtutor and the architecture independent '
                                'runtime\n'
                                ' files, used, if available, by all vim variants available in '
                                'Debian.\n'
                                ' Example of such runtime files are: online documentation, rules '
                                'for\n'
                                ' language-specific syntax highlighting and indentation, color '
                                'schemes,\n'
                                ' and standard plugins.',
                 'Essential': 'no',
                 'Homepage': 'https://www.vim.org/',
                 'Installed-Size': '38426',
                 'Maintainer': 'Debian Vim Maintainers <team+vim@tracker.debian.org>',
                 'Multi-Arch': 'foreign',
                 'Priority': 'optional',
                 'Protected': 'no',
                 'Recommends': 'vim | vim-gtk3 | vim-motif | vim-nox | vim-tiny',
                 'Section': 'editors',
                 'Source': 'vim',
                 'Status': 'install ok installed',
                 'Summary': 'Vi IMproved - Runtime files',
                 'Version': '2:9.1.1230-2+deb13u2'},
 'vim-tiny': {'Architecture': 'amd64',
              'Conffiles': ' /etc/vim/vimrc.tiny 2eef1685cce57398be3763940dbced84',
              'Depends': 'vim-common (= 2:9.1.1230-2+deb13u2), libacl1 (>= 2.2.23), libc6 (>= '
                         '2.34), libselinux1 (>= 3.1~), libtinfo6 (>= 6)',
              'Description': 'Vi IMproved - enhanced vi editor - compact version\n'
                             ' Vim is an almost compatible version of the UNIX editor Vi.\n'
                             ' .\n'
                             ' This package contains a minimal version of Vim compiled with no GUI '
                             'and\n'
                             " a small subset of features. This package's sole purpose is to "
                             'provide\n'
                             ' the vi binary for base installations.\n'
                             ' .\n'
                             ' If a vim binary is wanted, try one of the following more '
                             'featureful\n'
                             ' packages: vim, vim-nox, vim-motif, or vim-gtk3.',
              'Essential': 'no',
              'Homepage': 'https://www.vim.org/',
              'Installed-Size': '1831',
              'Maintainer': 'Debian Vim Maintainers <team+vim@tracker.debian.org>',
              'Multi-Arch': 'no',
              'Priority': 'important',
              'Protected': 'no',
              'Provides': 'editor',
              'Section': 'editors',
              'Source': 'vim',
              'Status': 'install ok installed',
              'Suggests': 'indent',
              'Summary': 'Vi IMproved - enhanced vi editor - compact version',
              'Version': '2:9.1.1230-2+deb13u2'},
 'wget': {'Architecture': 'amd64',
          'Conffiles': ' /etc/wgetrc c43064699caf6109f4b3da0405c06ebb',
          'Conflicts': 'wget-ssl',
          'Depends': 'libc6 (>= 2.38), libgnutls30t64 (>= 3.8.1), libidn2-0 (>= 0.6), '
                     'libnettle8t64, libpcre2-8-0 (>= 10.22), libpsl5t64 (>= 0.16.0), libuuid1 (>= '
                     '2.16), zlib1g (>= 1:1.1.4)',
          'Description': 'retrieves files from the web\n'
                         ' Wget is a network utility to retrieve files from the web\n'
                         ' using HTTP(S) and FTP, the two most widely used internet\n'
                         ' protocols. It works non-interactively, so it will work in\n'
                         ' the background, after having logged off. The program supports\n'
                         ' recursive retrieval of web-authoring pages as well as FTP\n'
                         ' sites -- you can use Wget to make mirrors of archives and\n'
                         ' home pages or to travel the web like a WWW robot.\n'
                         ' .\n'
                         ' Wget works particularly well with slow or unstable connections\n'
                         ' by continuing to retrieve a document until the document is fully\n'
                         ' downloaded. Re-getting files from where it left off works on\n'
                         ' servers (both HTTP and FTP) that support it. Both HTTP and FTP\n'
                         ' retrievals can be time stamped, so Wget can see if the remote\n'
                         ' file has changed since the last retrieval and automatically\n'
                         ' retrieve the new version if it has.\n'
                         ' .\n'
                         ' Wget supports proxy servers; this can lighten the network load,\n'
                         ' speed up retrieval, and provide access behind firewalls.',
          'Essential': 'no',
          'Homepage': 'https://www.gnu.org/software/wget/',
          'Installed-Size': '3784',
          'Maintainer': 'Noël Köthe <noel@debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'standard',
          'Protected': 'no',
          'Recommends': 'ca-certificates',
          'Section': 'web',
          'Status': 'install ok installed',
          'Summary': 'retrieves files from the web',
          'Version': '1.25.0-2'},
 'whiptail': {'Architecture': 'amd64',
              'Depends': 'libc6 (>= 2.38), libnewt0.52 (>= 0.52.25), libpopt0 (>= 1.14), libslang2 '
                         '(>= 2.2.4)',
              'Description': 'Displays user-friendly dialog boxes from shell scripts\n'
                             ' Whiptail is a "dialog" replacement using newt instead of ncurses. '
                             'It\n'
                             ' provides a method of displaying several different types of dialog '
                             'boxes\n'
                             ' from shell scripts. This allows a developer of a script to interact '
                             'with\n'
                             ' the user in a much friendlier manner.',
              'Essential': 'no',
              'Homepage': 'https://pagure.io/newt',
              'Installed-Size': '61',
              'Maintainer': 'Alastair McKinstry <mckinstry@debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'utils',
              'Source': 'newt',
              'Status': 'install ok installed',
              'Summary': 'Displays user-friendly dialog boxes from shell scripts',
              'Version': '0.52.25-1'},
 'wtmpdb': {'Architecture': 'amd64',
            'Breaks': 'util-linux (<< 2.40.1-3)',
            'Conffiles': ' /etc/init.d/wtmpdb-update-boot 223b0e09a310370ec95cb1c296f12a01',
            'Depends': 'libaudit1 (>= 1:2.2.1), libc6 (>= 2.38), libsystemd0 (>= 222), libwtmpdb0 '
                       '(= 0.73.0-3+deb13u1)',
            'Description': 'utility to display login/logout/reboot information\n'
                           " This package provides the program wtmpdb, which reads wtmpdb's\n"
                           ' database of user logins/logouts and system reboots.\n'
                           ' .\n'
                           ' It provides a year 2038-safe replacement for the traditional Unix\n'
                           ' "last" utility.\n'
                           ' .\n'
                           ' This tool is used within Debian as the integration point for the\n'
                           ' system to record reboots, rotate the wtmpdb logs or import old wtmp\n'
                           ' login records.',
            'Essential': 'no',
            'Homepage': 'https://github.com/thkukuk/wtmpdb/',
            'Installed-Size': '74',
            'Maintainer': 'Andrew Bower <andrew@bower.uk>',
            'Multi-Arch': 'foreign',
            'Priority': 'standard',
            'Protected': 'no',
            'Recommends': 'libpam-wtmpdb, logrotate',
            'Replaces': 'util-linux (<< 2.40.1-3)',
            'Section': 'admin',
            'Status': 'install ok installed',
            'Summary': 'utility to display login/logout/reboot information',
            'Version': '0.73.0-3+deb13u1'},
 'xml-core': {'Architecture': 'all',
              'Conffiles': ' /etc/sgml/xml-core.cat 055ba0bd3154c0a58b9bf8a0c9ecf2fa',
              'Depends': 'sed (>= 4.1.2-8), sgml-base (>= 1.28)',
              'Description': 'XML infrastructure and XML catalog file support\n'
                             ' This package creates the XML infrastructure directories and '
                             'provides\n'
                             ' XML catalog file support in compliance with the current Debian XML\n'
                             ' Policy draft:\n'
                             ' .\n'
                             '   * infrastructure directories:\n'
                             '      - /etc/xml\n'
                             '      - /usr/share/xml/{declaration,entities,misc,schema}\n'
                             '      - /usr/local/share/xml/{declaration,entities,misc,schema}\n'
                             ' .\n'
                             '   * XML catalog schema: OASIS XML Catalog Committee Specification '
                             '1.0\n'
                             ' .\n'
                             '   * update-xmlcatalog(8): tool for maintaining the root XML '
                             'catalog\n'
                             "     file and the package XML catalog files in the '/etc/xml' "
                             'directory\n'
                             '     as well as local XML catalog files.\n'
                             ' .\n'
                             '   * dh_installxmlcatalogs(1): debhelper tool for installing local '
                             'XML\n'
                             '     catalog files and registering XML entities in package XML '
                             'catalog\n'
                             '     files and the root XML catalog file (requires debhelper '
                             'package)',
              'Essential': 'no',
              'Installed-Size': '114',
              'Maintainer': 'Debian QA Group <packages@qa.debian.org>',
              'Multi-Arch': 'foreign',
              'Priority': 'optional',
              'Protected': 'no',
              'Section': 'text',
              'Status': 'install ok installed',
              'Suggests': 'debhelper (>= 9.20120909)',
              'Summary': 'XML infrastructure and XML catalog file support',
              'Version': '0.19'},
 'xz-utils': {'Architecture': 'amd64',
              'Breaks': 'lzip (<< 1.8~rc2), manpages-de (<< 4.17.0-2~bpo11+1), manpages-fr (<< '
                        '4.17.0-2~bpo11+1), pristine-tar (<< 1.50+nmu1)',
              'Conflicts': 'lzma (<< 9.22-1), xz-lzma',
              'Depends': 'libc6 (>= 2.34), liblzma5 (>= 5.6.2)',
              'Description': 'XZ-format compression utilities\n'
                             ' XZ is the successor to the Lempel-Ziv/Markov-chain Algorithm\n'
                             ' compression format, which provides memory-hungry but powerful\n'
                             ' compression (often better than bzip2) and fast, easy '
                             'decompression.\n'
                             ' .\n'
                             ' This package provides the command line tools for working with XZ\n'
                             ' compression, including xz, unxz, xzcat, xzgrep, and so on. They '
                             'can\n'
                             ' also handle the older LZMA format, and if invoked via appropriate\n'
                             ' symlinks will emulate the behavior of the commands in the lzma\n'
                             ' package.\n'
                             ' .\n'
                             ' The XZ format is similar to the older LZMA format but includes '
                             'some\n'
                             ' improvements for general use:\n'
                             ' .\n'
                             "  * 'file' magic for detecting XZ files;\n"
                             '  * crc64 data integrity check;\n'
                             '  * limited random-access reading support;\n'
                             '  * improved support for multithreading (not used in xz-utils);\n'
                             '  * support for flushing the encoder.',
              'Essential': 'no',
              'Homepage': 'https://tukaani.org/xz/',
              'Installed-Size': '1424',
              'Maintainer': 'Sebastian Andrzej Siewior <sebastian@breakpoint.cc>',
              'Multi-Arch': 'foreign',
              'Priority': 'standard',
              'Protected': 'no',
              'Provides': 'lzma',
              'Replaces': 'lzip (<< 1.8~rc2), manpages-de (<< 4.17.0-2~bpo11+1), manpages-fr (<< '
                          '4.17.0-2~bpo11+1), xz-lzma',
              'Section': 'utils',
              'Status': 'install ok installed',
              'Summary': 'XZ-format compression utilities',
              'Version': '5.8.1-1+deb13u2'},
 'zlib1g': {'Architecture': 'amd64',
            'Breaks': 'libxml2 (<< 2.7.6.dfsg-2), texlive-binaries (<< 2023.20230311.66589-8)',
            'Conflicts': 'zlib1 (<= 1:1.0.4-7)',
            'Depends': 'libc6 (>= 2.14)',
            'Description': 'compression library - runtime\n'
                           ' zlib is a library implementing the deflate compression method found\n'
                           ' in gzip and PKZIP.  This package includes the shared library.',
            'Essential': 'no',
            'Homepage': 'http://zlib.net/',
            'Installed-Size': '172',
            'Maintainer': 'Mark Brown <broonie@debian.org>',
            'Multi-Arch': 'same',
            'Priority': 'required',
            'Protected': 'no',
            'Provides': 'libz1',
            'Section': 'libs',
            'Source': 'zlib',
            'Status': 'install ok installed',
            'Summary': 'compression library - runtime',
            'Version': '1:1.3.dfsg+really1.3.1-1+deb13u1'},
 'zstd': {'Architecture': 'amd64',
          'Depends': 'libc6 (>= 2.34), libgcc-s1 (>= 3.0), liblz4-1 (>= 1.8.0), liblzma5 (>= '
                     '5.1.1alpha+20120614), libstdc++6 (>= 14), zlib1g (>= 1:1.1.4)',
          'Description': 'fast lossless compression algorithm -- CLI tool\n'
                         ' Zstd, short for Zstandard, is a fast lossless compression algorithm, '
                         'targeting\n'
                         ' real-time compression scenarios at zlib-level compression ratio.\n'
                         ' .\n'
                         ' This package contains the CLI program implementing zstd.',
          'Essential': 'no',
          'Homepage': 'https://github.com/facebook/zstd',
          'Installed-Size': '2320',
          'Maintainer': 'RPM packaging team <team+pkg-rpm@tracker.debian.org>',
          'Multi-Arch': 'foreign',
          'Priority': 'optional',
          'Protected': 'no',
          'Section': 'utils',
          'Source': 'libzstd',
          'Status': 'install ok installed',
          'Summary': 'fast lossless compression algorithm -- CLI tool',
          'Version': '1.5.7+dfsg-1'}}
