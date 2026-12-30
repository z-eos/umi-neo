# umi-neo

Mojo reincarnation of [umi](https://github.com/z-eos/umi)

```
#> cd /path/to/root/of/proj
#> morbo script/umi
#> go to http://localhost:3000
```

### Config

config file is expected to reside in `conf/`

all its keys, with their types and defaults, are at the end of
`lib/Umi/Config.pm`; `script/umi-config` compares a file with them, see
`perldoc script/umi-config`. A key that is not in the file has its
default; with an error in the file Umi does not start

```
#> script/umi-config new > conf/umi.yml   # a file to start with
#> script/umi-config check                # errors and unknown keys
#> script/umi-config diff                 # what differs from the defaults
#> script/umi-config diff -m              # keys not in the file, with their defaults
#> script/umi-config convert              # write umi.yml.new with the present key names
#> script/umi-config help KEY             # what a key means, its type and default
#> script/umi-config default              # a complete file with all defaults
```

a single value of it can be set for one start by an environment variable
(unless `remap_env: 0` is in the file), see ENVIRONMENT in `perldoc lib/Umi.pm`

```
#> UMI_CFG_debug__level=1 morbo script/umi
```

### Tests

```
#> cd /path/to/root/of/proj
#> prove -lrv t
```
