LOG_STEP_IN "- Adding A73 V530 Adreno618 gpu from a73xqxx"

if [ "$TARGET_PLATFORM_SDK_VERSION" -lt "36" ]; then
    for ABI in lib lib64; do
        for BLOB in \
            egl/eglSubDriverAndroid.so \
            egl/libEGL_adreno.so \
            egl/libGLESv1_CM_adreno.so \
            egl/libGLESv2_adreno.so \
            egl/libq3dtools_adreno.so \
            egl/libq3dtools_esx.so \
            hw/vulkan.adreno.so \
            libCB.so \
            libadreno_utils.so \
            libgsl.so \
            libllvm-glnext.so \
            libllvm-qcom.so; do
            ADD_TO_WORK_DIR "a73xqxx" "vendor" "$ABI/$BLOB" 0 0 644 "u:object_r:same_process_hal_file:s0"
        done
    done
fi

LOG_STEP_OUT
