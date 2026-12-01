{
  "targets": [
    {
      "target_name": "acap_napi",
      "sources": ["native/acap_napi.c"],
      "include_dirs": ["../../crates/acap-ffi/include"],
      "defines": ["NAPI_VERSION=8"],
      "conditions": [
        [
          "OS=='linux'",
          {
            "libraries": [
              "-L<(module_root_dir)/../../target/release",
              "-lacap",
              "-Wl,-rpath,<(module_root_dir)/../../target/release"
            ]
          }
        ],
        [
          "OS=='mac'",
          {
            "libraries": [
              "-L<(module_root_dir)/../../target/release",
              "-lacap",
              "-Wl,-rpath,<(module_root_dir)/../../target/release"
            ]
          }
        ],
        [
          "OS=='win'",
          {
            "libraries": ["<(module_root_dir)/../../target/release/acap.dll.lib"]
          }
        ]
      ]
    }
  ]
}
