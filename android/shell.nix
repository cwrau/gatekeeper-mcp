let
  pkgs = import (fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/0e38b80e89954d74990f056730ca713b6d95cdd6.tar.gz";
    sha256 = "0hqmlcgdyjh076lmgnxg8xjwsbxvx8bck9h96sr5biz5kgmdpzpn";
  }) {
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
  };
  sdk = (pkgs.androidenv.composeAndroidPackages {
    platformVersions = [ "37.0" ];
    buildToolsVersions = [ "37.0.0" ];
    includeEmulator = false;
    includeSystemImages = false;
    includeNDK = false;
  }).androidsdk;
in
pkgs.mkShell {
  packages = [ sdk pkgs.jdk17 ];
  ANDROID_HOME = "${sdk}/libexec/android-sdk";
  ANDROID_SDK_ROOT = "${sdk}/libexec/android-sdk";
  JAVA_HOME = "${pkgs.jdk17}";
  shellHook = ''
    export GRADLE_USER_HOME="$PWD/.gradle-home"
  '';
}
