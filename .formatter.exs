# Keep these patterns literal so Plumbline can track formatter inputs.
[
  inputs: [
    "{mix,.formatter,.formatter-legacy,.plumbline}.exs",
    "{bench,config,lib,tools,examples,test}/**/*.{ex,exs}"
  ],
  excludes: ["{examples,test}/**/{deps,_build}/**/*.{ex,exs}"]
]
