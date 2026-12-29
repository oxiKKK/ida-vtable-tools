# VTable Context Tools

**VTable Context Tools** is an **IDA Pro 9.X** plugin that adds right-click actions for probable vtable entries in disassembly and pseudocode views.

## Features

![](assets/context.png)

### Dump a C++ interface skeleton (`.hpp`) from detected vtable slots.

```cpp
// VTable: 0x180000000 | End (exclusive): 0x180000038 | Methods: 7 | Pointer size: 8 bytes
class CBasePlayerController
{
public:
    virtual ~CBasePlayerController() = default;

    virtual void nullsub_1011(); // 0 0x0
    virtual void nullsub_1874(); // 1 0x8
    virtual void sub_180A71030(); // 2 0x10
    virtual void sub_180A5A550(); // 3 0x18
    virtual void sub_180A63920(); // 4 0x20
    virtual void sub_180A65D50(); // 5 0x28
    virtual void sub_1803BDDE0(); // 6 0x30
...
```

### Copy vtable information to the clipboard.

Right-click a vtable entry and open **VTable Tools → Copy**:

![alt text](assets/copy-options.png)

### Annotate vtable slots or rename target methods with slot metadata.

The context menu action supports two modes:

Mode A adds a regular comment to each vtable slot so you can see lines like:

```cpp
dq offset CEngineClient__sub_18007C450 ; 61 0x1E8
```

Mode B renames each unique target function by appending the slot index and relative offset, for example:

```cpp
CEngineClient__sub_18007C450_61_1E8
```

![](assets/annotation.png)

### Rename vtable target methods with a class prefix.

![](assets/rename.png)

### Set the first parameter as typed `this` (pointer) for vtable methods.

![](assets/this_ptr.png)

### Show current slot index and relative offset for the selected vtable entry.

![](assets/slot.png)

### Jump to a method by index or byte offset.

Pick **Jump to Method...** from the context menu inside a vtable, then enter either a 0-based index or a byte offset. The value accepts decimal, `0x` hex, `0b` binary, or bare hex. The cursor is moved to the matching slot.

![](assets/jump-to.png)

## License

MIT License - see [LICENSE](LICENSE) for details.
