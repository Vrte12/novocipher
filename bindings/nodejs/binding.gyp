{
  "targets": [
    {
      "target_name": "novocipher_native",
      "sources": ["src/addon.cc"],
      "include_dirs": ["../../core-c/include"],
      "libraries": [],
      "conditions": [
        ["OS=='win'", {
          "libraries": ["../../core-c/build/Release/novocipher_static.lib"]
        }],
        ["OS!='win'", {
          "libraries": ["-L../../core-c/build", "-lnovocipher"]
        }]
      ]
    }
  ]
}
