Pod::Spec.new do |spec|
  spec.name = "KpqC"
  spec.version = "0.2.2"
  spec.summary = "Swift APIs for AIMer, HAETAE, NTRU+, and SMAUG-T."
  spec.description = <<-DESC
    Pure Swift implementations of the AIMer and HAETAE signature schemes and
    NTRU+ and SMAUG-T key encapsulation mechanisms (KEMs).
  DESC
  spec.homepage = "https://github.com/KpqC/kpqc-swift"
  spec.license = { type: "MIT", file: "LICENSE" }
  spec.author = { "osuolfou" => "osuolfou@naver.com" }
  spec.source = {
    git: "https://github.com/KpqC/kpqc-swift.git",
    tag: "v#{spec.version}"
  }

  spec.module_name = "KpqC"
  spec.swift_versions = ["5.8"]
  spec.ios.deployment_target = "15.0"
  spec.osx.deployment_target = "12.0"
  spec.tvos.deployment_target = "15.0"
  spec.watchos.deployment_target = "9.0"

  spec.source_files = "Sources/KpqC/**/*.swift"
  spec.preserve_paths = [
    "LICENSES/*",
    "THIRD_PARTY_NOTICES.md",
  ]

  spec.test_spec "Tests" do |test_spec|
    test_spec.ios.deployment_target = "15.0"
    test_spec.osx.deployment_target = "12.0"
    test_spec.tvos.deployment_target = "15.0"
    test_spec.source_files = "Tests/KpqCTests/*.swift"
  end
end
