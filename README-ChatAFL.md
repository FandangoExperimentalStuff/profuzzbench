# ChatAFL: Large Language Model guided Protocol Fuzzing

ChatAFL extends AFLNet with an LLM that extracts message grammars, enriches the seeds and generates new messages when coverage stalls.

For more information about ChatAFL, please check the repository at <https://github.com/ChatAFLndss/ChatAFL>

# Running ChatAFL with ProFuzzBench

The text-based targets include a `Dockerfile-chatafl` that builds ChatAFL on top of the default Dockerfile for the target; ChatAFL fuzzes the same build as AFLNet. [llm-endpoint.patch](fuzzers/chatafl/llm-endpoint.patch) reads the LLM endpoint, model and API key from the environment:
```bash
cp chatafl.env.example chatafl.env   # set CHATAFL_LLM_API_KEY
```

To build a target for ChatAFL:
```bash
SUBJECTS="FTP/LightFTP:lightftp" scripts/execution/profuzzbench_build_all.sh
```

To fuzz it:
```bash
FUZZERS=chatafl TARGETS=lightftp ./launch.sh
```
