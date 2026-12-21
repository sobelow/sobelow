# Older Mix versions ignore :excludes. Apply the same patterns before
# formatting to keep nested example and fixture builds out of the input.
{options, _} = Code.eval_file(".formatter.exs", __DIR__)
expand = fn patterns -> Enum.flat_map(patterns, &Path.wildcard(&1, match_dot: true)) end
excluded = MapSet.new(expand.(options[:excludes]))

[inputs: Enum.reject(expand.(options[:inputs]), &MapSet.member?(excluded, &1))]
