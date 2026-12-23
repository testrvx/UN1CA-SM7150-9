LOG_STEP_IN "- Patching libgui.so (keep legacy OMX AVC hardware codecs)"

# UN1CA's stock codecs patch removes OMX.qcom.video.decoder.avc(.secure) because
# the S23 libgui enforces BufferQueue generation-number equality in
# attachBuffer(). Instead of dropping the legacy codecs (and HW AVC decode),
# neutralize that check so the codecs stay usable.
LIBGUI="$WORK_DIR/system/system/lib64/libgui.so"
if [ ! -f "$LIBGUI" ]; then
    ABORT "File not found: ${LIBGUI//$WORK_DIR\//}"
fi

python3 "$MODPATH/patch_libgui.py" "$LIBGUI" || ABORT "Failed to patch libgui.so"

if [ -f "$WORK_DIR/system/system/lib/libgui.so" ]; then
    LOG "- WARN: 32-bit libgui.so present; patch only covers 64-bit (mediacodec/ACodec are 64-bit)"
fi

LOG_STEP_OUT
