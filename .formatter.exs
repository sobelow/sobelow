# Standalone examples and fixtures may have their own dependencies and builds.
sources =
  for path <- Path.wildcard("{examples,test}/**/*.{ex,exs}"),
      not String.contains?(path, ["/deps/", "/_build/"]),
      do: path

[
  inputs: ["{mix,.formatter}.exs", "{bench,config,lib,tools}/**/*.{ex,exs}" | sources]
]
