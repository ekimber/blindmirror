{ lib
, stdenv
, fetchurl
, jdk21
, makeWrapper
, clojureJar ? fetchurl {
    url = "https://repo1.maven.org/maven2/org/clojure/clojure/1.12.8/clojure-1.12.8.jar";
    hash = "sha256-f70jN+NKxXy1AdGyI4yiVEU14s1i3icdOAD40q/P/7c=";
  }
, specJar ? fetchurl {
    url = "https://repo1.maven.org/maven2/org/clojure/spec.alpha/0.5.238/spec.alpha-0.5.238.jar";
    hash = "sha256-lM2ZtupjlkHzevSGCmQ7btOZ7lqL5dcXz/C2Y8jXUHc=";
  }
, coreSpecsJar ? fetchurl {
    url = "https://repo1.maven.org/maven2/org/clojure/core.specs.alpha/0.4.74/core.specs.alpha-0.4.74.jar";
    hash = "sha256-63OsCM9JuoQMiLpnvu8RM2ylVDM9lAiAjXiUbg/rnds=";
  }
}:

stdenv.mkDerivation (finalAttrs: {
  pname = "blindmirror";
  version = "0.1.0";

  src = lib.cleanSource ../.;

  nativeBuildInputs = [ jdk21 makeWrapper ];

  dontConfigure = true;

  buildPhase = ''
    runHook preBuild

    mkdir -p build/classes build/stage
    cp="${clojureJar}:${specJar}:${coreSpecsJar}:src"
    ${jdk21}/bin/java -cp "$cp" clojure.main -e \
      "(binding [*compile-path* \"build/classes\"] (doseq [ns '[blindmirror.util blindmirror.crypto blindmirror.remote blindmirror.server blindmirror.sync blindmirror.core]] (compile ns)))"

    cp -r src/. build/stage/
    cp -r build/classes/. build/stage/
    ${jdk21}/bin/jar --create --file blindmirror.jar -C build/stage .

    runHook postBuild
  '';

  doCheck = true;

  checkPhase = ''
    runHook preCheck
    export LANG=C.UTF-8 LC_ALL=C.UTF-8
    ${jdk21}/bin/java \
      -cp "test:src:${clojureJar}:${specJar}:${coreSpecsJar}" \
      clojure.main -m blindmirror.test-runner
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall

    install -Dm644 blindmirror.jar "$out/share/blindmirror/blindmirror.jar"
    mkdir -p "$out/bin"
    makeWrapper ${jdk21}/bin/java "$out/bin/blindmirror" \
      --add-flags "-cp ${clojureJar}:${specJar}:${coreSpecsJar}:$out/share/blindmirror/blindmirror.jar" \
      --add-flags "clojure.main -m blindmirror.core"

    runHook postInstall
  '';

  meta = {
    description = "Encrypted directory synchronisation with a zero-knowledge server";
    license = lib.licenses.mit;
    mainProgram = "blindmirror";
    platforms = lib.platforms.unix;
  };
})
