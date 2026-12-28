# umi-neo

Mojo reincarnation of [umi](https://github.com/z-eos/umi)

```
#> cd /path/to/root/of/proj
#> morbo script/umi
#> go to http://localhost:3000
```

### Config

config file is expected to reside in `conf/`

a single value of it can be set for one start by an environment variable
(needs `remap_env: 1` in the file), see ENVIRONMENT in `perldoc lib/Umi.pm`

```
#> UMI_CFG_debug__level=1 morbo script/umi
```

### Tests

```
#> cd /path/to/root/of/proj
#> prove -lrv t
```
