#include "ntfs_analyzer.h"
#include <objbase.h>

void RunList::Print() const {
    if (runs.empty()) {
        std::cout << "    无数据运行" << std::endl;
        return;
    }

    std::cout << "    运行列表 (" << runs.size() << " 个运行):" << std::endl;
    std::cout << "    起始VCN: " << start_vcn << ", 结束VCN: " << end_vcn << std::endl;
    std::cout << "    分配大小: " << allocated_size << " 字节" << std::endl;
    std::cout << "    数据大小: " << data_size << " 字节" << std::endl;

    uint64_t current_vcn = 0;

    for (size_t i = 0; i < runs.size(); i++) {
        const auto& run = runs[i];
        std::cout << "      运行 #" << (i + 1) << ": ";

        if (run.is_sparse) {
            std::cout << "[稀疏] VCN " << current_vcn << "-"
                << (current_vcn + run.length - 1)
                << " (长度: " << run.length << " 簇)";
        }
        else {
            // 直接使用 run.abs_lcn，不需要任何累加逻辑
            uint64_t start_lcn = run.abs_lcn;
            std::cout << "VCN " << current_vcn << "-"
                << (current_vcn + run.length - 1)
                << " -> LCN " << start_lcn << "-"
                << (start_lcn + run.length - 1)
                << " (长度: " << run.length << " 簇)";
        }
        std::cout << std::endl;
        current_vcn += run.length;
    }
}

NTFSAnalyzer::NTFSAnalyzer() : hVolume(INVALID_HANDLE_VALUE),
bytes_per_sector(0),
bytes_per_cluster(0),
mft_start_cluster(0),
mft_start_offset(0),
mft_record_size(0),
mft_record_count(0),
mftmirr_start_offset(0) {
    memset(&boot_sector, 0, sizeof(boot_sector));
}

NTFSAnalyzer::~NTFSAnalyzer() {
    if (hVolume != INVALID_HANDLE_VALUE) {
        DWORD bytes_returned;
        DeviceIoControl(hVolume, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);
        CloseHandle(hVolume);
    }
}

bool NTFSAnalyzer::OpenVolumeReadOnly(const wchar_t* volume_path) {
    std::wcout << L"[*] 以只读方式打开卷: " << volume_path << std::endl;
    if (hVolume && hVolume != INVALID_HANDLE_VALUE) {
        CloseHandle(hVolume);
    }

    hVolume = CreateFileW(volume_path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL);

    if (hVolume == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] 只读句柄打开失败。" << std::endl;
        return false;
    }

    return true;
}

bool NTFSAnalyzer::OpenVolume(const wchar_t* volume_path) {
    DWORD br;
    std::wcout << L"[*] 准备初始化卷: " << volume_path << std::endl;
    if (hVolume) CloseHandle(hVolume);
    // --- 第一步：强制卸载 (Dismount) ---
    // 目的是踢掉资源管理器、杀毒软件等持有的句柄
    HANDLE h_dismount = CreateFileW(volume_path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

    if (h_dismount != INVALID_HANDLE_VALUE) {
        if (DeviceIoControl(h_dismount, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &br, NULL)) {
        }
        CloseHandle(h_dismount);
        // 关闭句柄后，系统会意识到该卷可以重新被挂载
        Sleep(700); // 给 PnP 管理器一点响应时间
    }

    // --- 第二步：测试锁定 (Lock Test) ---
    // 验证经过卸载后，我们是否能真正获得独占权
    // [已加入循环重试逻辑]
    bool lock_success = false;
    const int MAX_LOCK_RETRIES = 25;

    for (int i = 1; i <= MAX_LOCK_RETRIES; ++i) {
        HANDLE h_lock_test = CreateFileW(volume_path, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

        if (h_lock_test != INVALID_HANDLE_VALUE) {
            if (DeviceIoControl(h_lock_test, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &br, NULL)) {
                DeviceIoControl(h_lock_test, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &br, NULL);
                CloseHandle(h_lock_test);
                lock_success = true;
                break;
            }
            else {
                DWORD err = GetLastError();
                if (i == MAX_LOCK_RETRIES) {
                    std::cerr << "[-] 锁定测试最终失败 (错误码: " << err << ")。可能存在系统级文件占用。" << std::endl;
                }
                CloseHandle(h_lock_test);
            }
        }
        else {
            if (i == MAX_LOCK_RETRIES) {
                std::cerr << "[-] 无法打开测试句柄。" << std::endl;
            }
        }
        // 阶梯式退避等待
        Sleep(200 * i);
    }

    if (!lock_success) return false;

    // --- 第三步：正式打开业务句柄 ---
    // 此时卷应该处于干净且可访问的状态
    //std::cout << "[3/3] 正在打开最终业务句柄..." << std::endl;
    hVolume = CreateFileW(volume_path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL);

    if (hVolume == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] 业务句柄打开失败。" << std::endl;
        return false;
    }

    return true;
}

// 读取引导扇区
bool NTFSAnalyzer::ReadNtfsVolumeData() {
    if (hVolume == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] NTFS 卷句柄无效，无法读取卷信息。" << std::endl;
        return false;
    }

    NTFS_VOLUME_DATA_BUFFER ntfsData = {};
    DWORD bytesReturned = 0;
    if (!DeviceIoControl(hVolume, FSCTL_GET_NTFS_VOLUME_DATA, NULL, 0,
        &ntfsData, sizeof(ntfsData), &bytesReturned, NULL)) {
        std::cerr << "[-] 读取 NTFS 卷信息失败，错误码: " << GetLastError() << std::endl;
        return false;
    }

    // 仅填充 ReadPartitionInfos/PrintPartitionInfo 需要的字段
    boot_sector.bytes_per_sector = (uint16_t)ntfsData.BytesPerSector;
    boot_sector.sectors_per_cluster = (uint8_t)(ntfsData.BytesPerCluster / ntfsData.BytesPerSector);
    boot_sector.mft_start_cluster = ntfsData.MftStartLcn.QuadPart;
    boot_sector.mftmirr_start_cluster = ntfsData.Mft2StartLcn.QuadPart;

    // 从 NTFS_VOLUME_DATA_BUFFER 直接得到记录大小
    mft_record_size = (int32_t)ntfsData.BytesPerFileRecordSegment;
    bytes_per_sector = ntfsData.BytesPerSector;
    bytes_per_cluster = ntfsData.BytesPerCluster;

    return true;
}

bool NTFSAnalyzer::ReadBootSector() {
    DWORD bytes_read = 0;
    DWORD sector_size = 512;  // 目前先固定512字节

    // 读取引导扇区
    std::vector<uint8_t> buffer(sector_size);
    LARGE_INTEGER li = { 0 };

    if (!SetFilePointerEx(hVolume, li, NULL, FILE_BEGIN)) {
        std::cerr << "定位失败，错误代码: " << GetLastError() << std::endl;
        return false;
    }

    if (!ReadFile(hVolume, buffer.data(), sector_size, &bytes_read, NULL)) {
        std::cerr << "读取引导扇区失败，错误代码: " << GetLastError() << std::endl;
        return false;
    }

    if (bytes_read != sector_size) {
        std::cerr << "读取不完整，期望 " << sector_size << " 字节，实际 " << bytes_read << " 字节" << std::endl;
        return false;
    }

    // 解析引导扇区
    memcpy(&boot_sector, buffer.data(), sizeof(BootSector));

    // 验证签名
    if (boot_sector.signature != 0xAA55) {
        std::cerr << "无效的引导扇区签名: 0x" << std::hex << boot_sector.signature << std::dec << std::endl;
        return false;
    }

    // 验证OEM ID
    std::string oem_id(boot_sector.oem_id, 8);
    if (oem_id != "NTFS    ") {
        std::cerr << "非NTFS文件系统，OEM ID: " << oem_id << std::endl;
        return false;
    }

    // 获取关键信息
    bytes_per_sector = boot_sector.bytes_per_sector;
    bytes_per_cluster = bytes_per_sector * boot_sector.sectors_per_cluster;
    mft_start_cluster = boot_sector.mft_start_cluster;

    // --- 新增：计算并记录总簇数 ---
    if (boot_sector.sectors_per_cluster > 0) {
        total_clusters = boot_sector.total_sectors / boot_sector.sectors_per_cluster;
    }
    else {
        total_clusters = 0; // 异常情况处理
    }

    // 计算MFT记录大小
    int8_t clusters_per_mft = boot_sector.clusters_per_mft_record;
    if (clusters_per_mft > 0) {
        mft_record_size = clusters_per_mft * bytes_per_cluster;
    }
    else {
        mft_record_size = 1 << (-clusters_per_mft);
    }

    mft_start_offset = mft_start_cluster * bytes_per_cluster;
    mftmirr_start_offset = boot_sector.mftmirr_start_cluster;

    //std::cout << "\n=== NTFS引导扇区信息汇总 ===" << std::endl;
    //std::cout << "OEM ID: " << oem_id << std::endl;
    //std::cout << "扇区大小: " << bytes_per_sector << " 字节" << std::endl;
    //std::cout << "每簇扇区数: " << (int)boot_sector.sectors_per_cluster << std::endl;
    //std::cout << "簇大小: " << bytes_per_cluster << " 字节" << std::endl;
    //std::cout << "MFT起始簇: " << mft_start_cluster << std::endl;
    //std::cout << "MFT记录大小: " << mft_record_size << " 字节" << std::endl;
    //std::cout << "MFT起始偏移: 0x" << std::hex << mft_start_offset << std::dec << std::endl;
    //std::cout << "卷序列号: " << std::hex << boot_sector.volume_serial_number << std::dec << std::endl;
    //std::cout << "MFTMirr起始簇: " << mftmirr_start_offset << " (偏移 0x38)" << std::endl;
    //std::cout << "总扇区数: " << boot_sector.total_sectors << std::endl;
    //std::cout << "总簇数: " << total_clusters << std::endl; // 打印确认
    //std::cout << "MFT记录总数: " << GetMftRecordCount() << std::endl;

    return true;
}

// 获取MFT记录总数
bool NTFSAnalyzer::GetMftRecordCount() {
    std::cout << "\n=== 获取MFT记录总数 ===" << std::endl;

    // 读取MFT记录0（$MFT自身）
    std::vector<uint8_t> mft_record;
    if (!GetMftRecord(0, mft_record)) {
        std::cerr << "无法读取$MFT记录" << std::endl;
        return false;
    }

    // 解析$DATA属性以获取MFT大小
    RunList mft_data = ParseRunListFromMftRecord(mft_record);
    if (mft_data.runs.empty()) {
        std::cerr << "无法解析$MFT的$DATA属性" << std::endl;
        return false;
    }

    // 计算MFT总大小（字节）
    uint64_t mft_total_size = mft_data.data_size;

    // 计算MFT记录总数
    mft_record_count = mft_total_size / mft_record_size;

    std::cout << "  MFT总大小: " << mft_total_size << " 字节" << std::endl;
    std::cout << "  MFT记录大小: " << mft_record_size << " 字节" << std::endl;
    std::cout << "  MFT记录总数: " << mft_record_count << std::endl;

    return true;
}

bool NTFSAnalyzer::GetMftRecord(uint64_t record_number, std::vector<uint8_t>& record_data) {
    if (mft_run_list.runs.empty()) {
        if (!InitRecord0RunList()) return false;
    }

    uint64_t logical_byte_offset = record_number * mft_record_size;
    uint64_t logical_cluster_offset = logical_byte_offset / bytes_per_cluster;
    uint32_t byte_offset_within_cluster = logical_byte_offset % bytes_per_cluster;

    uint64_t current_vcn = 0;
    uint64_t target_physical_offset = 0;
    bool found = false;

    for (const auto& run : mft_run_list.runs) {
        // 检查逻辑簇是否落在当前运行范围内 (VCN 范围)
        if (logical_cluster_offset >= current_vcn && logical_cluster_offset < (current_vcn + run.length)) {
            if (run.is_sparse) {
                // MFT 记录通常不会在稀疏区域，但逻辑上应该返回全 0
                std::cerr << "[-] 警告：MFT 记录 #" << record_number << " 位于稀疏区域" << std::endl;
                return false;
            }

            // 计算该记录在物理磁盘上的精确字节偏移
            uint64_t cluster_offset_in_run = logical_cluster_offset - current_vcn;
            // 直接使用 run.abs_lcn
            target_physical_offset = (run.abs_lcn + cluster_offset_in_run) * bytes_per_cluster + byte_offset_within_cluster;
            found = true;
            break;
        }
        current_vcn += run.length;
    }

    if (!found) {
        std::cerr << "[-] 错误：无法在物理映射中定位 MFT 记录 #" << record_number << std::endl;
        return false;
    }

    // 执行物理读取 (代码逻辑保持不变)
    record_data.assign(mft_record_size, 0);
    LARGE_INTEGER li;
    li.QuadPart = target_physical_offset;
    DWORD bytes_read;

    if (!SetFilePointerEx(hVolume, li, NULL, FILE_BEGIN) ||
        !ReadFile(hVolume, record_data.data(), mft_record_size, &bytes_read, NULL)) {
        return false;
    }

    if (memcmp(record_data.data(), "FILE", 4) != 0) {
        return false;
    }

    return true;
}


/**
 * 初始化目标点 (通用版：支持缩容与扩容，MB 对齐)
 * @param target_size_gb: 目标大小（GB）
 * @return: 是否成功初始化
 */
bool NTFSAnalyzer::InitializeTargetPoint(double target_size_gb) {
    std::cout << "\n========== 初始化目标边界 (MB 对齐模式) ==========" << std::endl;

    if (bytes_per_cluster == 0 || total_clusters == 0) {
        std::cerr << "[-] 错误：卷信息未初始化，请先读取引导扇区。" << std::endl;
        return false;
    }

    // 1. 定义常量与目标计算
    const uint64_t one_mb_bytes = 1024 * 1024;
    const uint64_t clusters_per_mb = one_mb_bytes / bytes_per_cluster;
    uint64_t target_size_bytes = (uint64_t)(target_size_gb * 1024 * 1024 * 1024);

    // 2. 执行 MB 对齐计算
    uint64_t raw_target_clusters = target_size_bytes / bytes_per_cluster;
    // 向下取整到最近的 1MB 边界对应的簇
    uint64_t aligned_target_clusters = (raw_target_clusters / clusters_per_mb) * clusters_per_mb;

    // 存储通用的边界 LCN
    this->boundary_lcn = aligned_target_clusters;

    // 3. UI 反馈当前与目标状态
    double current_gb = (double)total_clusters * bytes_per_cluster / (1024 * 1024 * 1024);
    double actual_target_gb = (double)this->boundary_lcn * bytes_per_cluster / (1024 * 1024 * 1024);

    std::cout << "当前卷大小: " << std::fixed << std::setprecision(2) << current_gb << " GB (" << total_clusters << " 簇)" << std::endl;
    std::cout << "目标边界点: " << actual_target_gb << " GB (" << this->boundary_lcn << " 簇)" << std::endl;

    // 4. 根据操作类型执行不同的评估逻辑
    if (this->boundary_lcn > total_clusters) {
        // --- 扩容模式 ---
        std::cout << "[+] 检测到扩容需求：直接更新边界，跳过数据迁移评估。" << std::endl;
        return true;
    }
    else if (this->boundary_lcn == total_clusters) {
        // --- 大小未变 ---
        std::cout << "[!] 目标大小与当前一致，无需操作。" << std::endl;
        return true;
    }
    else {
        // --- 缩容模式 ---
        std::cout << "[*] 检测到缩容需求：启动物理数据迁移可行性评估..." << std::endl;

        if (volume_bitmap.empty()) {
            if (!ReadBitmap()) return false;
        }

        uint64_t clusters_to_move = 0;
        uint64_t free_space_in_safe_zone = 0;

        // 扫描安全区 (0 ~ boundary_lcn - 1)
        for (uint64_t lcn = 0; lcn < this->boundary_lcn; lcn++) {
            if (!IsClusterUsed(lcn)) free_space_in_safe_zone++;
        }

        // 扫描需撤离区 (boundary_lcn ~ total_clusters - 1)
        for (uint64_t lcn = this->boundary_lcn; lcn < total_clusters; lcn++) {
            if (IsClusterUsed(lcn)) clusters_to_move++;
        }

        std::cout << "\n--- 缩容可行性评估 ---" << std::endl;
        std::cout << "待撤离数据: " << clusters_to_move << " 簇 ("
            << (double)clusters_to_move * bytes_per_cluster / one_mb_bytes << " MB)" << std::endl;
        std::cout << "左侧空闲区: " << free_space_in_safe_zone << " 簇 ("
            << (double)free_space_in_safe_zone * bytes_per_cluster / one_mb_bytes << " MB)" << std::endl;

        uint64_t safety_margin = 10240; // 40MB 预留缓冲
        if (free_space_in_safe_zone < (clusters_to_move + safety_margin)) {
            std::cerr << "[-] 错误：左侧剩余空间不足以容纳右侧搬迁数据！" << std::endl;
            return false;
        }

        std::cout << "[+] 评估通过：物理层可执行缩容。" << std::endl;
        return true;
    }
}

bool NTFSAnalyzer::InitRecord0RunList() {
    // --- 新增：检查是否已经初始化过 ---
    if (!mft_run_list.runs.empty()) {
        return true;
    }

    std::cout << "[+] 正在初始化 $MFT (Record 0) 物理分布映射..." << std::endl;
    // 1. 根据引导扇区给出的绝对偏移，读取 MFT 的第 0 号记录
    std::vector<uint8_t> record_0(mft_record_size);
    LARGE_INTEGER li;
    li.QuadPart = mft_start_offset; // 这是 bootSector 解析出来的物理字节偏移
    DWORD bytes_read;

    if (!SetFilePointerEx(hVolume, li, NULL, FILE_BEGIN) ||
        !ReadFile(hVolume, record_0.data(), mft_record_size, &bytes_read, NULL)) {
        std::cerr << "[-] 无法读取 MFT 记录 0。错误码: " << GetLastError() << std::endl;
        return false;
    }

    // 2. 直接调用你现有的函数解析 RunList
    mft_run_list = ParseRunListFromMftRecord(record_0);

    if (mft_run_list.runs.empty()) {
        std::cerr << "[-] 未能在 MFT 记录 0 中找到有效的 $DATA 运行列表。" << std::endl;
        return false;
    }

    std::cout << "[OK] $MFT 物理映射初始化完成。" << std::endl;
    return true;
}


// 从MFT记录中解析运行列表
RunList NTFSAnalyzer::ParseRunListFromMftRecord(const std::vector<uint8_t>& record) {
    RunList result;

    if (record.size() < 0x30) {
        std::cerr << "MFT记录太小" << std::endl;
        return result;
    }

    // 获取属性偏移
    uint16_t attrs_offset = *reinterpret_cast<const uint16_t*>(record.data() + 0x14);

    const uint8_t* attr_ptr = record.data() + attrs_offset;
    const uint8_t* record_end = record.data() + record.size();

    while (attr_ptr < record_end) {
        const AttributeHeader* attr = reinterpret_cast<const AttributeHeader*>(attr_ptr);

        // 检查结束标记
        if (attr->type == 0xFFFFFFFF) {
            break;
        }

        // 只处理$DATA属性 (0x80) 且是非常驻的
        if (attr->type == 0x80 && attr->non_resident) {
            const uint8_t* attr_data = attr_ptr + sizeof(AttributeHeader);
            const NonResidentAttribute* non_res =
                reinterpret_cast<const NonResidentAttribute*>(attr_data);

            result.start_vcn = non_res->start_vcn;
            result.end_vcn = non_res->end_vcn;
            result.allocated_size = non_res->allocated_size;
            result.data_size = non_res->data_size;

            // 解析数据运行
            if (non_res->run_array_offset > 0) {
                const uint8_t* run_ptr = attr_ptr + non_res->run_array_offset;
                result.runs = ParseDataRuns(run_ptr, attr_ptr + attr->length);
            }

            break;  // 只处理第一个$DATA属性
        }
        // 移动到下一个属性
        attr_ptr += attr->length;
        if (attr->length == 0) {
            std::cerr << "属性长度为0，中止遍历" << std::endl;
            break;
        }
    }
    return result;
}


// 解析数据运行列表：将磁盘相对偏移转换为绝对 LCN
std::vector<DataRun> NTFSAnalyzer::ParseDataRuns(const uint8_t* run_ptr, const uint8_t* attr_end) {
    std::vector<DataRun> runs;
    // current_lcn 用于在解析过程中追踪绝对位置
    int64_t current_lcn = 0;
    while (run_ptr < attr_end && *run_ptr != 0x00) {
        uint8_t header = *run_ptr++;
        uint8_t length_size = header & 0x0F;
        uint8_t offset_size = (header >> 4) & 0x0F;
        DataRun run;

        // 1. 解析长度 (Cluster Count)
        run.length = 0;
        for (int i = 0; i < length_size; i++) {
            run.length |= (static_cast<uint64_t>(*run_ptr++) << (i * 8));
        }
        // 2. 解析偏移并转换为绝对 LCN
        if (offset_size > 0) {
            int64_t relative_offset = 0;
            // 检查是否为负数（符号位扩展）
            bool is_negative = (run_ptr[offset_size - 1] & 0x80) != 0;
            if (is_negative) {
                relative_offset = -1; // 初始化为全 1 (补码表示负数)
                for (int i = 0; i < offset_size; i++) {
                    // 清除对应字节并填入实际数据
                    ((uint8_t*)&relative_offset)[i] = run_ptr[i];
                }
            }
            else {
                relative_offset = 0;
                for (int i = 0; i < offset_size; i++) {
                    ((uint8_t*)&relative_offset)[i] = run_ptr[i];
                }
            }
            run_ptr += offset_size;
            run.is_sparse = false;
            // --- 核心转换步骤 ---
            // NTFS 存储的是相对于上一个 Run 起始位置的偏移
            current_lcn += relative_offset;
            run.abs_lcn = (uint64_t)current_lcn; // 存储计算后的绝对 LCN
        }
        else {
            // 稀疏运行：没有物理偏移
            run.abs_lcn = 0;
            run.is_sparse = true;
            // 注意：稀疏运行不改变 current_lcn 的基准值
        }
        runs.push_back(run);
    }
    return runs;
}


// 从MFT记录中提取文件名（返回string版本）
std::string NTFSAnalyzer::ParseFilenameFromMftRecord(const std::vector<uint8_t>& record) {
    std::string filename = "";

    if (record.size() < 0x30) {
        return filename;
    }

    // 验证签名
    uint32_t magic = *reinterpret_cast<const uint32_t*>(record.data());
    if (magic != 0x454C4946) {  // "FILE"
        return filename;
    }

    // 获取属性偏移
    uint16_t attrs_offset = *reinterpret_cast<const uint16_t*>(record.data() + 0x14);
    if (attrs_offset >= record.size()) {
        return filename;
    }

    const uint8_t* attr_ptr = record.data() + attrs_offset;
    const uint8_t* record_end = record.data() + record.size();

    // 遍历所有属性
    while (attr_ptr < record_end) {
        const AttributeHeader* attr = reinterpret_cast<const AttributeHeader*>(attr_ptr);

        // 检查结束标记
        if (attr->type == 0xFFFFFFFF) {
            break;
        }

        if (attr->length == 0) {
            break;  // 无效属性长度
        }

        // 处理$FILE_NAME属性 (0x30)
        if (attr->type == 0x30) {
            // 获取属性内容起始位置
            uint16_t content_offset = 0;
            bool is_resident = !attr->non_resident;  // 更清晰的变量名

            if (!is_resident) {  // 非常驻属性
                // 非常驻属性，跳过非驻留头
                content_offset = sizeof(AttributeHeader) + sizeof(NonResidentAttribute);
            }
            else {  // 常驻属性
                // 常驻属性的内容偏移在偏移0x14处
                content_offset = *reinterpret_cast<const uint16_t*>(attr_ptr + 0x14);
            }

            const uint8_t* content_ptr = attr_ptr + content_offset;

            if (content_ptr + 66 > record_end) {
                break;  // 超出范围
            }

            // 获取文件名长度
            uint8_t name_length = content_ptr[64];

            if (name_length == 0 || name_length > 255) {
                break;  // 无效文件名长度
            }

            // 检查是否有足够的空间容纳文件名
            if (content_ptr + 66 + name_length * 2 > record_end) {
                break;
            }

            // 提取文件名（Unicode 宽字符）
            const wchar_t* wname = reinterpret_cast<const wchar_t*>(content_ptr + 66);

            // 将宽字符串转换为UTF-8字符串
            int size_needed = WideCharToMultiByte(CP_UTF8, 0, wname, name_length, NULL, 0, NULL, NULL);
            if (size_needed > 0) {
                filename.resize(size_needed);
                WideCharToMultiByte(CP_UTF8, 0, wname, name_length, &filename[0], size_needed, NULL, NULL);
            }

            // 调试输出
            if (!filename.empty()) {
                // std::cout << "记录 #" << record_id << ": 找到文件名: " << filename << std::endl;
            }

            return filename;  // 找到第一个文件名就返回
        }

        // 移动到下一个属性
        attr_ptr += attr->length;
    }
    return filename;
}


// 获取所有MFT记录信息
bool NTFSAnalyzer::GetAllMFTRecordsInfo() {
    std::cout << "\n=== 获取所有MFT记录信息 ===" << std::endl;

    mft_records_info.clear();

    // 首先获取MFT记录总数
    if (mft_record_count == 0) {
        if (!GetMftRecordCount()) {
            return false;
        }
    }

    std::cout << "开始扫描 " << mft_record_count << " 个MFT记录..." << std::endl;

    // 记录扫描的起始时间
    auto start_time = std::chrono::steady_clock::now();

    // 从记录5开始（跳过系统文件），扫描到MFT记录总数
    // 但我们可以设置一个限制，避免扫描过多记录
    // uint64_t max_records_to_scan = min(mft_record_count, 1000ULL);  // 限制扫描数量

    for (uint64_t i = 0; i < mft_record_count; i++) {
        std::vector<uint8_t> mft_record;

        if (!GetMftRecord(i, mft_record)) {
            continue;  // 跳过无法读取的记录
        }

        MFTRecordInfo info;
        info.record_id = i;

        // 尝试从记录中提取文件名
        std::string filename = ParseFilenameFromMftRecord(mft_record);
        std::cout << "文件名：" << filename << std::endl;
        if (!filename.empty()) {
            info.filename = filename;
            info.is_directory = IsDirectoryMftRecord(mft_record);
            info.parent_id = GetParentIDFromMftRecord(mft_record);

            mft_records_info.push_back(info);

            // 每读取100个记录输出一次进度
            if (i % 100 == 0) {
                std::cout << "已扫描 " << i << " 个记录，找到 " << mft_records_info.size()
                    << " 个有效文件" << std::endl;
            }
        }
    }

    // 记录扫描的结束时间
    auto end_time = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

    std::cout << "扫描完成，找到 " << mft_records_info.size() << " 个文件/目录" << std::endl;
    std::cout << "扫描耗时: " << duration.count() << " 毫秒" << std::endl;

    return true;
}

bool NTFSAnalyzer::ReadBitmap() {
    std::cout << "\n=== 获取卷簇位图 (物理直读模式) ===" << std::endl;

    // 1. 获取 MFT #6 记录
    std::vector<uint8_t> rec6;
    if (!GetMftRecord(6, rec6)) {
        std::cerr << "[-] 无法读取 MFT #6 记录" << std::endl;
        return false;
    }

    // 2. 找到 $DATA 属性
    auto active_attributes = ParseAllRunListsFromMFTRecord(rec6);
    AttributeRunInfo* bitmap_attr = nullptr;
    for (auto& attr : active_attributes) {
        if (attr.type == 0x80) {
            bitmap_attr = &attr;
            break;
        }
    }

    if (!bitmap_attr) {
        std::cerr << "[-] 未在 MFT #6 中找到 $DATA 属性" << std::endl;
        return false;
    }

    // 3. 计算总分配大小 (逻辑保持不变)
    uint64_t total_allocated_bytes = 0;
    uint64_t total_clusters_in_runs = 0;

    for (const auto& run : bitmap_attr->rl.runs) {
        total_clusters_in_runs += run.length;
    }
    total_allocated_bytes = total_clusters_in_runs * bytes_per_cluster;

    volume_bitmap.clear();
    volume_bitmap.resize(total_allocated_bytes);
    bitmap_size_clusters = total_allocated_bytes * 8;

    std::cout << "[Bitmap] 运行列表总长: " << total_clusters_in_runs << " 簇" << std::endl;
    std::cout << "[Bitmap] 准备物理读取 " << total_allocated_bytes << " 字节..." << std::endl;

    // 4. 物理读取数据
    uint64_t buffer_offset = 0;
    // --- 已移除 int64_t current_lcn = 0; ---

    for (const auto& run : bitmap_attr->rl.runs) {
        // --- 直接使用 run.abs_lcn，不再解析差分 ---
        uint64_t run_byte_count = run.length * bytes_per_cluster;

        if (run.is_sparse) {
            memset(volume_bitmap.data() + buffer_offset, 0, (size_t)run_byte_count);
        }
        else {
            LARGE_INTEGER pos;
            // 直接使用绝对簇号
            pos.QuadPart = run.abs_lcn * (uint64_t)bytes_per_cluster;

            if (!SetFilePointerEx(hVolume, pos, NULL, FILE_BEGIN)) {
                std::cerr << "[-] 定位 LCN " << run.abs_lcn << " 失败" << std::endl;
                return false;
            }

            DWORD read = 0;
            if (!ReadFile(hVolume, volume_bitmap.data() + buffer_offset, (DWORD)run_byte_count, &read, NULL)) {
                std::cerr << "[-] 读取失败 Err: " << GetLastError() << std::endl;
                return false;
            }

            if (read != run_byte_count) {
                std::cerr << "[!] 警告: 实际读取字节数 (" << read << ") 与 Run 长度 (" << run_byte_count << ") 不符" << std::endl;
            }
        }
        buffer_offset += run_byte_count;
    }

    std::cout << "[+] 物理位图读取完成。" << std::endl;
    return true;
}

// 启用指定特权的通用函数
bool NTFSAnalyzer::EnablePrivilege(LPCWSTR privilege_name) {
    HANDLE h_token;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    // 1. 获取当前进程的令牌句柄
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &h_token)) {
        std::cerr << "OpenProcessToken failed: " << GetLastError() << std::endl;
        return false;
    }

    // 2. 查看特权名对应的 LUID
    if (!LookupPrivilegeValueW(NULL, privilege_name, &luid)) {
        std::cerr << "LookupPrivilegeValue failed: " << GetLastError() << std::endl;
        CloseHandle(h_token);
        return false;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; // 设置为启用

    // 3. 调整令牌特权
    if (!AdjustTokenPrivileges(h_token, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        std::cerr << "AdjustTokenPrivileges failed: " << GetLastError() << std::endl;
        CloseHandle(h_token);
        return false;
    }

    // 注意：AdjustTokenPrivileges 返回 TRUE 并不代表成功，必须检查 GetLastError
    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        std::cerr << "该令牌不具备此特权: " << std::endl;
        CloseHandle(h_token);
        return false;
    }

    CloseHandle(h_token);
    return true;
}

// 建议在 main 函数开头调用
void NTFSAnalyzer::SetupEnvironment() {
    EnablePrivilege(SE_MANAGE_VOLUME_NAME); // 对应 SeManageVolumePrivilege
    EnablePrivilege(SE_BACKUP_NAME);        // 对应 SeBackupPrivilege
    EnablePrivilege(SE_RESTORE_NAME);       // 对应 SeRestorePrivilege
}


// 现在可以应对记录6为碎片的情况
bool NTFSAnalyzer::UpdateBitmapOnDisk(uint64_t start_lcn, uint32_t count, bool set_used) {
    // 1. 获取 $Bitmap 的最新 RunList (必须完整解析所有 Run)
    std::vector<uint8_t> bitmap_record;
    if (!GetMftRecord(6, bitmap_record)) {
        return false;
    }
    RunList bitmap_runs = ParseRunListFromMftRecord(bitmap_record);
    if (bitmap_runs.runs.empty()) return false;

    // 2. 内存操作：更新本地缓存 volume_bitmap
    for (uint64_t i = 0; i < count; i++) {
        uint64_t current_lcn = start_lcn + i;
        uint64_t byte_idx = current_lcn / 8;
        uint8_t bit_idx = current_lcn % 8;
        if (byte_idx < volume_bitmap.size()) {
            if (set_used) volume_bitmap[(size_t)byte_idx] |= (1 << bit_idx);
            else volume_bitmap[(size_t)byte_idx] &= ~(1 << bit_idx);
        }
    }

    // 3. 物理同步：根据 VCN 范围逐簇映射并写入
    uint64_t first_byte = start_lcn / 8;
    uint64_t last_byte = (start_lcn + count - 1) / 8;

    // 计算这些字节在 $Bitmap 文件中跨越的 VCN 范围
    uint64_t start_vcn = first_byte / bytes_per_cluster;
    uint64_t end_vcn = last_byte / bytes_per_cluster;

    for (uint64_t vcn = start_vcn; vcn <= end_vcn; vcn++) {
        // --- 核心映射：将文件内部偏移 vcn 转换为物理绝对地址 target_lcn ---
        uint64_t target_lcn = 0;
        uint64_t current_vcn_base = 0;
        bool found = false;

        for (const auto& run : bitmap_runs.runs) {
            // 检查目标 vcn 是否落在当前 run 的长度范围内
            if (vcn >= current_vcn_base && vcn < current_vcn_base + run.length) {
                if (!run.is_sparse) {
                    target_lcn = run.abs_lcn + (vcn - current_vcn_base);
                    found = true;
                }
                break; // 找到对应 Run，跳出查找
            }
            current_vcn_base += run.length;
        }

        if (!found) {
            // 正常情况下不应发生，除非 $Bitmap 损坏或存在稀疏空洞
            continue;
        }

        // 4. 执行物理写入
        LARGE_INTEGER pos;
        pos.QuadPart = target_lcn * (uint64_t)bytes_per_cluster;
        if (!SetFilePointerEx(hVolume, pos, NULL, FILE_BEGIN)) continue;

        uint64_t buffer_offset = vcn * (uint64_t)bytes_per_cluster;
        DWORD write_size = bytes_per_cluster;

        // 边界保护：防止最后一块簇超出位图实际大小
        if (buffer_offset + write_size > volume_bitmap.size()) {
            write_size = (DWORD)(volume_bitmap.size() - buffer_offset);
        }

        DWORD written = 0;
        if (!WriteFile(hVolume, &volume_bitmap[(size_t)buffer_offset], write_size, &written, NULL)) {
            std::cerr << "[-] 物理同步位图失败 VCN:" << vcn << " LCN:" << target_lcn << std::endl;
            return false;
        }
    }

    FlushFileBuffers(hVolume);
    return true;
}

/**
 * 在位图中搜索连续的空闲簇
 * @param needed_count 需要连续空闲的簇数量 (例如 16000)
 * @param start_search_lcn 从哪个 LCN 开始搜 (建议从卷的 1/3 或 1/2 处开始)
 * @param use_shrink_limit 是否受限于缩容边界。默认为 true (用于正式缩容)，设为 false 可全盘搜索 (用于测试打乱布局)
 * @return 返回起始 LCN，如果未找到则返回 0
 */
uint64_t NTFSAnalyzer::FindContinuousFreeClusters(uint32_t needed_count, uint64_t start_search_lcn, bool use_shrink_limit) {
    // 1. 基础环境检查
    if (volume_bitmap.empty()) {
        std::cerr << "[-] 错误：位图数据未加载，无法搜索空闲空间。" << std::endl;
        return 0;
    }

    // 2. 确定搜索边界
    // 如果开启了限制且已设置缩容边界，则在边界左侧搜索；否则全盘扫描。
    uint64_t search_limit = (use_shrink_limit && this->boundary_lcn > 0)
        ? this->boundary_lcn
        : this->total_clusters;

    // 3. 边界修正
    // 实际位图可能比 total_clusters 大（因为是按字节对齐），防止越界读取
    uint64_t max_bitmap_bits = (uint64_t)this->volume_bitmap.size() * 8;
    if (search_limit > max_bitmap_bits) {
        search_limit = max_bitmap_bits;
    }

    uint32_t continuous_count = 0;
    uint64_t first_free_lcn = 0;

    // 4. 开始线性扫描
    for (uint64_t current_lcn = start_search_lcn; current_lcn < search_limit; current_lcn++) {
        // 定位字节和位
        uint64_t byte_idx = current_lcn / 8;
        uint8_t bit_idx = current_lcn % 8;

        // 如果当前还没找到头，且整个字节都是 0xFF (全占用)，直接跳过这 8 个簇
        if (continuous_count == 0 && bit_idx == 0 && this->volume_bitmap[byte_idx] == 0xFF) {
            current_lcn += 7; // 循环末尾会 +1，所以这里 +7
            continue;
        }

        // 检查位状态: 0=空闲, 1=占用
        bool is_free = !(this->volume_bitmap[byte_idx] & (1 << bit_idx));

        if (is_free) {
            if (continuous_count == 0) {
                first_free_lcn = current_lcn; // 记录潜在的起始点
            }
            continuous_count++;

            // 找到满足条件的区域
            if (continuous_count >= needed_count) {
                /*std::cout << "[成功] 找到空闲区间: LCN " << first_free_lcn
                    << " - " << current_lcn << " (共 " << continuous_count << " 簇)" << std::endl;*/
                return first_free_lcn;
            }
        }
        else {
            // 遇到占用簇，重置计数器
            continuous_count = 0;
            first_free_lcn = 0;

            // 如果剩余的空间已经小于需要的数量，直接放弃
            if (search_limit - current_lcn < needed_count) {
                std::cout << "[中断] 剩余搜索空间不足 " << needed_count << " 簇，停止搜索。" << std::endl;
                break;
            }
        }
    }

    if (use_shrink_limit) {
        std::cerr << "[-] 警告：在缩容边界内(LCN < " << search_limit << ") 未找到足够的连续空闲空间。" << std::endl;
    }
    else {
        std::cerr << "[-] 警告：全盘搜索未找到足够的连续空闲空间。" << std::endl;
    }
    return 0;
}


/**
* 通用引导扇区字段更新函数
* @param offset 字段在引导扇区中的偏移 (例如: 0x30 为 MFT, 0x38 为 MFTMirr)
* @param new_value 要写入的 64 位值 (LCN)
* @param sync_backup 是否同步修改卷末尾的备份引导扇区
*/
bool NTFSAnalyzer::UpdateBootSector(uint32_t offset, uint64_t new_value, bool sync_backup = true) {
    std::cout << "[引导扇区] 尝试修改偏移 0x" << std::hex << offset << " 的值为: " << new_value << std::dec << std::endl;

    DWORD bytes_returned;
    //std::cout << "正在锁定卷..." << std::endl;
    //if (!DeviceIoControl(hVolume, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL)) {
    //    std::cerr << "锁定失败，可能有进程占用。错误码: " << GetLastError() << std::endl;
    //    // CloseHandle(hVol);
    //    // return false;
    //}
    //std::cout << "正在卸载卷 (Dismount)..." << std::endl;
    // DeviceIoControl(hVolume, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);

    // 1. 读取主引导扇区 (Sector 0)
    std::vector<uint8_t> boot_sector(512);
    DWORD bytes_read;
    LARGE_INTEGER zero = { 0 };

    SetFilePointerEx(hVolume, zero, NULL, FILE_BEGIN);
    if (!ReadFile(hVolume, boot_sector.data(), 512, &bytes_read, NULL)) {
        std::cerr << "读取主引导扇区失败" << std::endl;
        return false;
    }

    // 2. 修改指定偏移的值 (NTFS 的 LCN 通常是 64 位)
    *(uint64_t*)(boot_sector.data() + offset) = new_value;

    // 3. 写回主引导扇区
    SetFilePointerEx(hVolume, zero, NULL, FILE_BEGIN);
    if (!WriteFile(hVolume, boot_sector.data(), 512, &bytes_read, NULL)) {
        std::cerr << "写回主引导扇区失败" << std::endl;
        return false;
    }

    // 4. 同步修改备份引导扇区
    if (sync_backup) {
        // 获取卷的总扇区数以定位最后一个扇区
        // 注意：在你的 BootSector 结构体中 total_sectors 在 0x28 偏移处
        uint64_t total_sectors = *(uint64_t*)(boot_sector.data() + 0x28);
        LARGE_INTEGER backup_pos;
        backup_pos.QuadPart = (total_sectors - 1) * 512; // 最后一个扇区

        SetFilePointerEx(hVolume, backup_pos, NULL, FILE_BEGIN);
        // 写入同样的内容
        if (!WriteFile(hVolume, boot_sector.data(), 512, &bytes_read, NULL)) {
            std::cerr << "警告: 同步备份引导扇区失败 (位置: " << backup_pos.QuadPart << ")" << std::endl;
            // 备份失败通常不判定为全流程失败，但需要警告
        }
        else {
            std::cout << "[引导扇区] 备份引导扇区已同步更新。" << std::endl;
        }
    }

    FlushFileBuffers(hVolume);

    // --- 阶段 5: 释放 ---
    // std::cout << "正在解锁卷..." << std::endl;
    // DeviceIoControl(hVolume, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);
    std::cout << "[引导扇区] 更新成功。" << std::endl;
    return true;
}

/**
* 通用物理 LCN 范围迁移函数
* @param source_lcn 起始源 LCN
* @param target_lcn 目标起始 LCN
* @param cluster_count 迁移的簇数量
* @return 是否迁移成功
*/
bool NTFSAnalyzer::MigrateLcnRange(uint64_t source_lcn, uint64_t target_lcn, uint64_t cluster_count) {
    if (source_lcn == target_lcn || cluster_count == 0) return true;

    std::cout << "[物理迁移] 正在从 LCN " << source_lcn
        << " 迁移 " << cluster_count << " 簇到 LCN " << target_lcn << "..." << std::endl;

    // 1. 计算基本参数
    uint64_t cluster_size = (uint64_t)bytes_per_cluster;
    uint64_t total_bytes = cluster_count * cluster_size;

    // 设置缓冲区大小（例如每次处理 2MB，减小内存压力）
    const DWORD max_buffer_size = 2 * 1024 * 1024;
    std::vector<uint8_t> buffer(max_buffer_size);

    uint64_t bytes_processed = 0;

    // 2. 处理地址重叠 (Overlap) 情况
    // 如果 target_lcn 在 source_lcn 之后且有重叠，需要从后往前拷
    bool backward = (target_lcn > source_lcn) && (target_lcn < source_lcn + cluster_count);

    if (backward) {
        std::cout << "[警告] 检测到地址重叠，执行后向拷贝模式。" << std::endl;
    }

    while (bytes_processed < total_bytes) {
        // 计算当前块的大小
        DWORD current_chunk_size = (DWORD)min((uint64_t)max_buffer_size, total_bytes - bytes_processed);

        uint64_t current_source_offset, current_target_offset;

        if (backward) {
            // 后向模式：从末尾向前取块
            current_source_offset = (source_lcn * cluster_size) + (total_bytes - bytes_processed - current_chunk_size);
            current_target_offset = (target_lcn * cluster_size) + (total_bytes - bytes_processed - current_chunk_size);
        }
        else {
            // 前向模式：从头开始取块
            current_source_offset = (source_lcn * cluster_size) + bytes_processed;
            current_target_offset = (target_lcn * cluster_size) + bytes_processed;
        }

        // --- 读取源数据 ---
        LARGE_INTEGER src_pos;
        src_pos.QuadPart = current_source_offset;
        DWORD read;
        SetFilePointerEx(hVolume, src_pos, NULL, FILE_BEGIN);
        if (!ReadFile(hVolume, buffer.data(), current_chunk_size, &read, NULL) || read != current_chunk_size) {
            std::cerr << "物理读取失败，LCN 偏移: " << (current_source_offset / cluster_size) << std::endl;
            return false;
        }

        // --- 写入目标位置 ---
        LARGE_INTEGER dst_pos;
        dst_pos.QuadPart = current_target_offset;
        DWORD written;
        SetFilePointerEx(hVolume, dst_pos, NULL, FILE_BEGIN);
        if (!WriteFile(hVolume, buffer.data(), current_chunk_size, &written, NULL) || written != current_chunk_size) {
            std::cerr << "物理写入失败，LCN 偏移: " << (current_target_offset / cluster_size) << std::endl;
            return false;
        }

        bytes_processed += current_chunk_size;

        // 显示进度
        if (bytes_processed % (10 * 1024 * 1024) == 0 || bytes_processed == total_bytes) {
            std::cout << "\r进度: " << (bytes_processed * 100 / total_bytes) << "%" << std::flush;
        }
    }

    // 强制刷新缓冲区到磁盘
    FlushFileBuffers(hVolume);
    return true;
}


// 检查MFT记录是否是目录
bool NTFSAnalyzer::IsDirectoryMftRecord(const std::vector<uint8_t>& record) {
    if (record.size() < 0x16) {
        return false;
    }

    // 标准信息属性通常包含文件属性标志
    // 偏移0x16处的标志位
    uint16_t flags = *reinterpret_cast<const uint16_t*>(record.data() + 0x16);

    // 检查目录标志 (0x1000)
    return (flags & 0x1000) != 0;
}

// 从MFT记录中获取父目录ID
uint64_t NTFSAnalyzer::GetParentIDFromMftRecord(const std::vector<uint8_t>& record) {
    if (record.size() < 0x30) {
        return 0;
    }

    // 获取属性偏移
    uint16_t attrs_offset = *reinterpret_cast<const uint16_t*>(record.data() + 0x14);
    const uint8_t* attr_ptr = record.data() + attrs_offset;
    const uint8_t* record_end = record.data() + record.size();

    while (attr_ptr < record_end) {
        const AttributeHeader* attr = reinterpret_cast<const AttributeHeader*>(attr_ptr);

        // 检查结束标记
        if (attr->type == 0xFFFFFFFF) {
            break;
        }

        // 处理$FILE_NAME属性 (0x30)
        if (attr->type == 0x30) {
            const uint8_t* data_ptr = attr_ptr + sizeof(AttributeHeader);

            // 文件名属性的结构
#pragma pack(push, 1)
            struct FileNameAttribute {
                uint64_t parent_directory;
                // 其他字段...
            };
#pragma pack(pop)

            const FileNameAttribute* fna = reinterpret_cast<const FileNameAttribute*>(data_ptr);
            return fna->parent_directory;
        }

        // 移动到下一个属性
        attr_ptr += attr->length;
        if (attr->length == 0) {
            break;
        }
    }

    return 0;
}



/**
* 检查指定 LCN 在位图中的状态
* @param lcn 要检查的簇号
* @return true 为已占用 (1), false 为空闲 (0)
*/
bool NTFSAnalyzer::IsClusterUsed(uint64_t lcn) {
    // 【核心修正】如果查询的簇号超过了卷的总簇数，直接返回 false
    // 因为卷之外的簇不存在，也谈不上被占用
    if (lcn >= total_clusters) {
        return false;
    }

    if (volume_bitmap.empty()) {
        std::cerr << "[!] 内存位图为空，请先调用 getVolumeBitmap()" << std::endl;
        return false;
    }

    uint64_t byte_idx = lcn / 8;
    uint8_t bit_idx = lcn % 8;

    // 严防数组越界
    if (byte_idx >= volume_bitmap.size()) {
        return false;
    }

    // 检查位
    return (volume_bitmap[byte_idx] & (1 << bit_idx)) != 0;
}


/**
 * 通用属性 RunList 更新函数
 */
 // 这里的参数 record_buf 改为 vector 引用会更安全，方便传递给辅助函数
 // 如果接口必须是 uint8_t*，你需要临时转一下，但建议内部统一用 vector
bool NTFSAnalyzer::ApplyRunListUpdate(uint8_t* raw_buffer, uint32_t target_type, uint16_t instance_id, const std::vector<uint8_t>& new_run_list) {

    // 先还原数据 (Unfixup)
    uint16_t usa_offset = *(uint16_t*)(raw_buffer + 0x04);
    uint16_t usa_count = *(uint16_t*)(raw_buffer + 0x06);
    uint16_t* usa_array = (uint16_t*)(raw_buffer + usa_offset);
    uint16_t current_usn = usa_array[0];

    // 还原原始字节 (510, 1022)
    for (int i = 1; i < usa_count; i++) {
        int offset = i * 512 - 2;
        uint16_t* footer = (uint16_t*)(raw_buffer + offset);
        if (*footer == current_usn) {
            *footer = usa_array[i]; // 还原
        }
        else {
            // 如果此时校验失败，说明内存里的数据已经乱了，或者读取时就坏了
            std::cerr << "[-] ApplyRunListUpdate: USN Mismatch before edit!" << std::endl;
        }
    }

    // === 现在 raw_buffer 是一个线性的、无黑洞的逻辑流，可以安全地 memmove 了 ===

    uint32_t attr_offset = FindAttributeOffset(raw_buffer, target_type, instance_id);
    if (attr_offset == 0) return false;

    uint32_t old_attr_total_size = *(uint32_t*)(raw_buffer + attr_offset + 0x04);
    uint16_t run_list_rel_offset = *(uint16_t*)(raw_buffer + attr_offset + 0x20);
    uint32_t bytes_in_use = *(uint32_t*)(raw_buffer + 0x18);

    uint32_t rl_abs_offset = attr_offset + run_list_rel_offset;
    uint32_t new_rl_size = (uint32_t)new_run_list.size();
    uint32_t required_size = run_list_rel_offset + new_rl_size;
    uint32_t new_attr_total_size = (required_size + 7) & ~7;
    int32_t delta = (int32_t)new_attr_total_size - (int32_t)old_attr_total_size;


    if (delta != 0) {
        uint8_t* move_src = raw_buffer + attr_offset + old_attr_total_size;
        uint32_t move_size = bytes_in_use - (uint32_t)(move_src - raw_buffer);

        if (move_size > 0) {
            memmove(move_src + delta, move_src, move_size);
        }

        *(uint32_t*)(raw_buffer + 0x18) += delta;
        *(uint32_t*)(raw_buffer + attr_offset + 0x04) = new_attr_total_size;
    }

    // 检查 rl_abs_offset 是否真的避开了属性头(通常非驻留属性头是 0x40 字节)
    memset(raw_buffer + rl_abs_offset, 0, new_attr_total_size - run_list_rel_offset);
    memcpy(raw_buffer + rl_abs_offset, new_run_list.data(), new_rl_size);

    uint32_t final_in_use = *(uint32_t*)(raw_buffer + 0x18);
    uint32_t end_marker = *(uint32_t*)(raw_buffer + final_in_use - 4);

    //重新计算 USA 并保护
    // 递增序列号
    usa_array[0]++;
    uint16_t new_usn = usa_array[0];

    // 重新备份 510/1022 并写入新哨兵
    for (int i = 1; i < usa_count; i++) {
        int offset = i * 512 - 2;
        uint16_t* footer = (uint16_t*)(raw_buffer + offset);

        usa_array[i] = *footer; // 备份现在位于扇区末尾的真实数据 (可能是属性的一部分)
        *footer = new_usn;      // 写入哨兵
    }

    return true;
}



/**
* 辅助函数：在 MFT 记录 buffer 中查找指定类型属性的偏移量
* @param buffer MFT 记录的原始字节数据 (1024 bytes)
* @param type_code 属性类型代码 (例如 0x80 代表 $DATA)
* @return 属性在 buffer 中的偏移量，未找到则返回 0
*/
uint32_t NTFSAnalyzer::FindAttributeOffset(const uint8_t* buffer, uint32_t type_code, uint16_t instance_id) {
    uint16_t first_attr_offset = *(uint16_t*)(buffer + 0x14);
    uint32_t current_offset = first_attr_offset;

    while (current_offset + 4 <= 1024) {
        uint32_t current_type = *(uint32_t*)(buffer + current_offset);
        if (current_type == 0xFFFFFFFF) break;

        // 同时匹配类型和实例 ID
        uint16_t current_id = *(uint16_t*)(buffer + current_offset + 0x0E);
        if (current_type == type_code && current_id == instance_id) {
            return current_offset;
        }

        uint32_t attr_length = *(uint32_t*)(buffer + current_offset + 0x04);
        if (attr_length == 0) break;
        current_offset += attr_length;
    }
    return 0;
}

std::vector<uint8_t> NTFSAnalyzer::EncodeRunList(const std::vector<DataRun>& new_runs) {
    std::vector<uint8_t> buffer;
    int64_t last_lcn = 0;

    for (const auto& run : new_runs) {
        // --- A. 压缩长度 (Cluster Count) ---
        // 虽然长度在逻辑上是正数，但 NTFS 解析器会将其视为带符号数
        std::vector<uint8_t> len_bytes;
        uint64_t temp_len = run.length;
        do {
            len_bytes.push_back(temp_len & 0xFF);
            temp_len >>= 8;
        } while (temp_len > 0);

        // 【核心修正】：如果长度的最高字节最高位为 1，必须补 00 避免被解析为负数
        if (len_bytes.back() & 0x80) {
            len_bytes.push_back(0x00);
        }

        if (run.is_sparse) {
            uint8_t control_byte = (uint8_t)(len_bytes.size() & 0x0F);
            buffer.push_back(control_byte);
            buffer.insert(buffer.end(), len_bytes.begin(), len_bytes.end());
            continue;
        }
        else {
            // --- B. 压缩偏移 (LCN Offset) ---
            int64_t relative_offset = (int64_t)run.abs_lcn - last_lcn;
            last_lcn = (int64_t)run.abs_lcn;

            std::vector<uint8_t> off_bytes;
            int64_t temp_off = relative_offset;

            // 补码编码逻辑：确保最高字节的最高位（符号位）能正确代表正负
            while (true) {
                off_bytes.push_back(temp_off & 0xFF);
                // 停止条件：
                // 对于正数：temp_off 位移 7 位后等于 0 (最高位是0，且高位无剩余)
                // 对于负数：temp_off 位移 7 位后等于 -1 (最高位是1，且高位全是1)
                if (temp_off >= 0) {
                    if ((temp_off >> 7) == 0) break;
                }
                else {
                    if ((temp_off >> 7) == -1) break;
                }
                temp_off >>= 8;
            }

            // 构造控制字节
            uint8_t control_byte = (uint8_t)((off_bytes.size() << 4) | (len_bytes.size() & 0x0F));
            buffer.push_back(control_byte);
            buffer.insert(buffer.end(), len_bytes.begin(), len_bytes.end());
            buffer.insert(buffer.end(), off_bytes.begin(), off_bytes.end());
        }
    }

    buffer.push_back(0x00);
    return buffer;
}


/**
* 功能：在底层物理修改 MFT Record #3 ($Volume)，设置 VOLUME_IS_DIRTY 标志
* 参数：mft_start_lcn - 当前正在使用的 MFT 起始 LCN (应当传入搬迁后的新 LCN)
*/
bool NTFSAnalyzer::SetVolumeDirtyFlag(uint64_t mft_start_lcn) {
    std::cout << "[D] 正在准备设置卷脏标记 (Record #3)..." << std::endl;

    // 1. 读取 Record #3
    // 注意：Record 3 位于 MFT 的第 4 条记录 (索引从0开始，3 * 1024)
    std::vector<uint8_t> rec3(1024);
    LARGE_INTEGER rec3_pos;
    rec3_pos.QuadPart = (mft_start_lcn * bytes_per_cluster) + (3 * 1024);

    DWORD processed;
    SetFilePointerEx(hVolume, rec3_pos, NULL, FILE_BEGIN);
    if (!ReadFile(hVolume, rec3.data(), 1024, &processed, NULL)) {
        std::cerr << "[-] 错误：无法读取 MFT Record #3 进行置脏。" << std::endl;
        return false;
    }

    // 2. 校验签名是否为 "FILE"
    if (memcmp(rec3.data(), "FILE", 4) != 0) {
        std::cerr << "[-] 错误：Record #3 签名无效，可能 MFT 偏移计算错误。" << std::endl;
        return false;
    }

    // 3. 遍历属性寻找 $VOLUME_INFORMATION (0x70)
    // 属性起始偏移通常在 Record Header 的 0x14 处
    uint16_t attr_offset = *(uint16_t*)(rec3.data() + 0x14);
    bool found_dirty = false;

    while (attr_offset < 1024) {
        uint32_t attr_type = *(uint32_t*)(rec3.data() + attr_offset);
        if (attr_type == 0xFFFFFFFF) break; // 属性结束标志

        if (attr_type == 0x70) { // $VOLUME_INFORMATION
            // 获取属性体偏移（对于常驻属性，体偏移在 0x14 处）
            uint16_t value_offset = *(uint16_t*)(rec3.data() + attr_offset + 0x14);

            // $VOLUME_INFORMATION 结构体：
            // 0x00: 8 bytes (保留)
            // 0x08: 1 byte  (主版本)
            // 0x09: 1 byte  (次版本)
            // 0x0C: 2 bytes (Flags) -> 0x0001 = VOLUME_IS_DIRTY

            uint16_t* flags = (uint16_t*)(rec3.data() + attr_offset + value_offset + 0x0C);

            std::cout << "[D] 当前卷标志: 0x" << std::hex << *flags << std::dec << std::endl;

            // 设置脏标记
            *flags |= 0x0001;

            std::cout << "[+] 已修改卷标志为: 0x" << std::hex << *flags << std::dec << " (VOLUME_IS_DIRTY)" << std::endl;
            found_dirty = true;
            break;
        }

        uint32_t attr_len = *(uint32_t*)(rec3.data() + attr_offset + 0x04);
        if (attr_len == 0) break;
        attr_offset += attr_len;
    }

    if (!found_dirty) {
        std::cerr << "[-] 警告：在 Record #3 中未找到 $VOLUME_INFORMATION 属性。" << std::endl;
        return false;
    }

    // 4. 写回新位置的 Record #3
    SetFilePointerEx(hVolume, rec3_pos, NULL, FILE_BEGIN);
    if (!WriteFile(hVolume, rec3.data(), 1024, &processed, NULL)) {
        std::cerr << "[-] 错误：无法写回已置脏的 Record #3。" << std::endl;
        return false;
    }

    // 5. 同步到 MFTMirr (镜像)
    // 镜像通常只保存前 4 条记录，Record #3 是最后一条
    LARGE_INTEGER mirr_rec3_pos;
    mirr_rec3_pos.QuadPart = (mftmirr_start_offset * bytes_per_cluster) + (3 * 1024);
    SetFilePointerEx(hVolume, mirr_rec3_pos, NULL, FILE_BEGIN);
    WriteFile(hVolume, rec3.data(), 1024, &processed, NULL);

    FlushFileBuffers(hVolume);
    std::cout << "[+] 卷脏标记同步完成。" << std::endl;
    return true;
}

std::vector<AttributeRunInfo> NTFSAnalyzer::ParseAllRunListsFromMFTRecord(const std::vector<uint8_t>& record) {
    std::vector<AttributeRunInfo> results;

    if (record.size() < 48) return results;

    // --- 【关键修复：创建副本并进行 Unfixup】 ---
    // 因为我们需要读取 0x1FE 处的真实 ID，必须还原被 USA 覆盖的字节
    std::vector<uint8_t> working_record = record;

    uint16_t usa_offset = *reinterpret_cast<const uint16_t*>(working_record.data() + 0x04);
    uint16_t usa_count = *reinterpret_cast<const uint16_t*>(working_record.data() + 0x06);

    if (usa_offset > 0 && usa_offset < working_record.size() && usa_count > 0) {
        uint16_t* usa_array = reinterpret_cast<uint16_t*>(working_record.data() + usa_offset);
        uint16_t current_usn = usa_array[0];

        for (int i = 1; i < usa_count; i++) {
            size_t sector_footer_offset = i * 512 - 2;
            if (sector_footer_offset + 2 <= working_record.size()) {
                uint16_t* footer = reinterpret_cast<uint16_t*>(working_record.data() + sector_footer_offset);
                // 只有当末尾确实是序列号时才还原（增强鲁棒性）
                if (*footer == current_usn) {
                    *footer = usa_array[i];
                }
            }
        }
    }
    // --- 【Unfixup 完成，现在 working_record 是逻辑连续的线性数据】 ---

    uint16_t attrs_offset = *reinterpret_cast<const uint16_t*>(working_record.data() + 0x14);
    const uint8_t* attr_ptr = working_record.data() + attrs_offset;
    const uint8_t* record_end = working_record.data() + working_record.size();

    while (attr_ptr + 8 <= record_end) {
        const AttributeHeader* attr = reinterpret_cast<const AttributeHeader*>(attr_ptr);

        if (attr->type == 0xFFFFFFFF) break;
        if (attr->length == 0) break;

        if (attr->non_resident) {
            AttributeRunInfo info;
            info.type = attr->type;

            // --- 提取宽字符流名 ---
            // 主要用于后面通过流名打开文件句柄
            if (attr->name_length > 0) {
                // name_offset 是相对于当前属性起始位置 attr_ptr 的字节偏移
                const wchar_t* name_ptr = reinterpret_cast<const wchar_t*>(attr_ptr + attr->name_offset);
                info.stream_name.assign(name_ptr, attr->name_length); 
            }
            else {
                info.stream_name = L"";
            }

            // 此时读取到的 instance_id 将是正确的 123，而不是被覆盖后的序列号
            info.instance_id = *reinterpret_cast<const uint16_t*>(attr_ptr + 0x0E);
            info.original_offset = (uint32_t)(attr_ptr - working_record.data());

            const uint8_t* attr_data = attr_ptr + sizeof(AttributeHeader);
            const NonResidentAttribute* non_res =
                reinterpret_cast<const NonResidentAttribute*>(attr_data);

            info.rl.start_vcn = non_res->start_vcn;
            info.rl.end_vcn = non_res->end_vcn;
            info.rl.allocated_size = non_res->allocated_size;
            info.rl.data_size = non_res->data_size;

            if (non_res->run_array_offset > 0) {
                const uint8_t* run_ptr = attr_ptr + non_res->run_array_offset;
                info.rl.runs = ParseDataRuns(run_ptr, attr_ptr + attr->length);
            }

            results.push_back(info);
        }

        attr_ptr += attr->length;
    }
    return results;
}

/**
 * 写入 MFT 记录（支持自动寻址与 $MFT 搬迁特殊处理）
 * @param record_index     MFT 记录的索引 (0, 1, 2...)
 * @param record_data      1024 字节的记录数据
 * @param override_base_lcn 仅在搬迁 $MFT 自身时使用。若提供，则记录 0 将写入此 LCN。
 */
bool NTFSAnalyzer::WriteMftRecord(uint64_t record_index, const std::vector<uint8_t>& record_data, uint64_t override_base_lcn) {
    if (record_data.size() != 1024) return false;

    LARGE_INTEGER write_pos;

    // 特殊处理：如果是搬迁中的记录 0，且提供了新位置
    // 此时我们不能查旧的 mft_run_list，因为新家还没"装修"好，直接计算物理位置
    if (record_index == 0 && override_base_lcn != 0) {
        write_pos.QuadPart = (override_base_lcn * (uint64_t)this->bytes_per_cluster);
    }
    else {
        // 普通逻辑：支持碎片化 MFT
        // 1. 计算该记录在 MFT 文件中的字节偏移
        uint64_t byte_offset_in_mft = record_index * 1024;

        // 2. 转换为 VCN
        uint64_t vcn = byte_offset_in_mft / this->bytes_per_cluster;

        // 3. 转换为 LCN
        uint64_t lcn = MftVcnToLcn(vcn);
        if (lcn == 0) {
            std::cerr << "[-] 错误：无法映射 MFT 记录 #" << record_index << " 的物理位置 (VCN 越界)" << std::endl;
            return false;
        }

        // 4. 计算在该簇内部的余数偏移
        uint32_t offset_in_cluster = byte_offset_in_mft % this->bytes_per_cluster;
        write_pos.QuadPart = (lcn * (uint64_t)this->bytes_per_cluster) + offset_in_cluster;
    }

    // 物理写入
    DWORD written = 0;
    if (!SetFilePointerEx(this->hVolume, write_pos, NULL, FILE_BEGIN)) return false;
    if (!WriteFile(this->hVolume, record_data.data(), 1024, &written, NULL)) {
        std::cerr << "写入错误, err: " << GetLastError() << std::endl;
        return false;
    }

    return (written == 1024);
}

std::string WStringToString(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int size_needed = WideCharToMultiByte(CP_ACP, 0, &wstr[0], (int)wstr.size(), NULL, 0, NULL, NULL);
    std::string str_to(size_needed, 0);
    WideCharToMultiByte(CP_ACP, 0, &wstr[0], (int)wstr.size(), &str_to[0], size_needed, NULL, NULL);
    return str_to;
}
std::string GuidToString(const GUID& guid) {
    wchar_t buffer[64];
    int len = StringFromGUID2(guid, buffer, 64);
    if (len <= 0) return "";
    return WStringToString(std::wstring(buffer));
}



std::string PartitionTypeToLabel(const GUID& typeGuid) {
    // Common GPT partition type GUIDs
    static const GUID EFI_SYSTEM_PARTITION = { 0xC12A7328, 0xF81F, 0x11D2, {0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B} };
    static const GUID MSR_PARTITION = { 0xE3C9E316, 0x0B5C, 0x4DB8, {0x81,0x7D,0xF9,0x2D,0xF0,0x02,0x15,0xAE} };
    static const GUID BASIC_DATA_PARTITION = { 0xEBD0A0A2, 0xB9E5, 0x4433, {0x87,0xC0,0x68,0xB6,0xB7,0x26,0x99,0xC7} };
    static const GUID RECOVERY_PARTITION = { 0xDE94BBA4, 0x06D1, 0x4D40, {0xA1,0x6A,0xBF,0xD5,0x01,0x79,0xD6,0xAC} };

    if (IsEqualGUID(typeGuid, EFI_SYSTEM_PARTITION)) return "EFI";
    if (IsEqualGUID(typeGuid, MSR_PARTITION)) return "MSR";
    if (IsEqualGUID(typeGuid, BASIC_DATA_PARTITION)) return "Data";
    if (IsEqualGUID(typeGuid, RECOVERY_PARTITION)) return "Recovery";
    return "Other";
}

std::wstring EnsureTrailingBackslash(const std::wstring& path) {
    if (path.empty()) return path;
    if (path.back() == L'\\') return path;
    return path + L"\\";
}

bool WaitForVolumeReady(const std::string& drive_letter) {
    std::string path = drive_letter;
    // 规范化路径：确保是 "D:\" 这种格式
    if (path.length() == 1) path += ":\\";
    else if (path.length() == 2 && path[1] == ':') path += "\\";
    else if (path.find("\\") == std::string::npos) path += "\\";

    // GetFileAttributesA 如果返回有效值，说明挂载管理器和文件系统都已就绪
    DWORD attr = GetFileAttributesA(path.c_str());
    return (attr != INVALID_FILE_ATTRIBUTES);
}

/**
 * 执行逻辑调整 (合并缩容与扩容)
 * 完全沿用原 ExecuteLogicalShrink 的逻辑范本
 */
bool NTFSAnalyzer::ExecuteLogicalResize(uint64_t target_boundary_lcn) {
    if (target_boundary_lcn == 0) {
        std::cerr << "[-] 错误：非法的目标边界 LCN。" << std::endl;
        return false;
    }

    // 1. 句柄管理：必须关闭句柄，确保 diskpart 拥有独占访问权
    if (hVolume != INVALID_HANDLE_VALUE) {
        // 强制将所有元数据和数据缓存刷新到磁盘
        FlushFileBuffers(hVolume);

        // 告诉 NTFS 驱动暂时停火 (强制文件系统同步)
        DWORD bytes_returned = 0;
        DeviceIoControl(hVolume, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);

        CloseHandle(hVolume);
        hVolume = INVALID_HANDLE_VALUE;
    }

    // 构造选择目标的标识符
    std::string volume_identifier;
    if (this->current_mount_point.length() >= 2 && this->current_mount_point[1] == ':') {
        volume_identifier = (char)this->current_mount_point[0];
    }
    else {
        volume_identifier = WStringToString(volume_guid_path);
        if (volume_identifier.back() != '\\') volume_identifier += '\\';
    }

    // --- 修正后的简单等待逻辑 ---
    std::cout << "[*] 等待卷 " << volume_identifier << " 重新上线..." << std::flush;
    bool ready = false;
    for (int i = 0; i < 20; ++i) { // 最多尝试 20 次，每次 500ms，总共 10 秒
        if (WaitForVolumeReady(volume_identifier)) {
            ready = true;
            break;
        }
        std::cout << "." << std::flush;
        Sleep(500);
    }

    if (!ready) {
        std::cerr << "\n[-] 错误：目标卷未能在 10 秒内上线。" << std::endl;
        return false;
    }
    std::cout << " [OK]" << std::endl;

    Sleep(1000);

    if (!EnsureVDSReady()) {
        std::cout << "vds服务崩溃!" << std::endl;
        return false;
    }

    // 3. 计算差异量
    uint64_t diff_mb = 0;
    bool is_shrink = false;

    if (target_boundary_lcn < this->total_clusters) {
        is_shrink = true;
        uint64_t clusters_to_reduce = this->total_clusters - target_boundary_lcn;
        diff_mb = (clusters_to_reduce * this->bytes_per_cluster) / (1024 * 1024);
    }
    else if (target_boundary_lcn > this->total_clusters) {
        is_shrink = false;
        uint64_t clusters_to_extend = target_boundary_lcn - this->total_clusters;
        diff_mb = max(0, (clusters_to_extend * this->bytes_per_cluster) / (1024 * 1024) - 1);
    }
    else {
        std::cout << "[!] 目标大小与当前大小一致，无需调整。" << std::endl;
        return true;
    }

    if (diff_mb == 0) {
        std::cout << "[!] 差异量不足 1MB，跳过逻辑调整。" << std::endl;
        return true;
    }


    // 5. 构造 diskpart 命令
    std::cout << "[!] 启动 diskpart 执行逻辑调整..." << std::endl;

    std::string command;
    if (is_shrink) {
        std::cout << "[I] 目标标识: " << volume_identifier << " | 计划缩减: " << diff_mb << " MB" << std::endl;
        command = "select volume " + volume_identifier + "\n" +
            "shrink desired=" + std::to_string(diff_mb) + " minimum=" + std::to_string(diff_mb) + "\n" +
            "exit\n";
    }
    else {
        std::cout << "[I] 目标标识: " << volume_identifier << " | 计划扩展: " << diff_mb << " MB" << std::endl;
        command = "select volume " + volume_identifier + "\n" +
            "extend size=" + std::to_string(diff_mb) + "\n" +
            "exit\n";
    }

    // --- 新增：打印实际调用的指令细节 ---
    std::cout << "-------------------------------------------" << std::endl;
    std::cout << "[DISKPART SCRIPT BEGIN]" << std::endl;
    std::cout << command;
    std::cout << "[DISKPART SCRIPT END]" << std::endl;
    std::cout << "-------------------------------------------" << std::endl;

    // 6. 执行管道调用
    FILE* pipe = _popen("diskpart", "w");
    if (!pipe) {
        std::cerr << "[-] 无法启动 diskpart 进程。" << std::endl;
        return false;
    }

    fwrite(command.c_str(), 1, command.size(), pipe);
    int result = _pclose(pipe);

    if (result == 0) {
        std::cout << "[+] diskpart 逻辑调整成功。" << std::endl;
        this->total_clusters = target_boundary_lcn;
        return true;
    }
    else {
        std::cerr << "[-] diskpart 执行失败，返回码: " << result << std::endl;
        return false;
    }
}


/**
 * 准备卷以进行物理搬迁
 * 核心逻辑：循环尝试 [Dismount -> Open -> Lock]
 * 修改点：增加重试次数至 25 次，并延长退避等待时间
 */
bool NTFSAnalyzer::LockAndDismountVolume(std::wstring& path) {
    DWORD br;
    const int MAX_RETRIES = 25; // 提升至 25 次
    bool locked = false;

    std::cout << "[*] 正在准备卷物理访问环境 (最大尝试次数: " << MAX_RETRIES << ")..." << std::endl;

    for (int i = 1; i <= MAX_RETRIES; ++i) {
        // 1. 每次重试前先尝试强制卸载，尝试关闭外部持有的旧句柄
        HANDLE h_tmp = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

        if (h_tmp != INVALID_HANDLE_VALUE) {
            DeviceIoControl(h_tmp, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &br, NULL);
            CloseHandle(h_tmp);
        }

        // 优化退避策略：初始等待 200ms，每多失败一次增加 200ms
        // 第 25 次尝试前将等待 5000ms (5秒)
        Sleep(200 * i);

        // 2. 重新打开业务句柄
        if (hVolume != INVALID_HANDLE_VALUE) {
            CloseHandle(hVolume);
        }

        hVolume = CreateFileW(path.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

        if (hVolume == INVALID_HANDLE_VALUE) {
            continue;
        }

        // 3. 核心步骤：尝试锁定
        if (DeviceIoControl(hVolume, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &br, NULL)) {
            // 4. 锁定成功后，立即执行 Dismount
            if (DeviceIoControl(hVolume, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &br, NULL)) {
                std::cout << "[+] 成功在第 " << i << " 次尝试中锁定并卸载卷。" << std::endl;
                locked = true;
                break;
            }
            else {
                // 如果 Lock 成功但 Dismount 失败，解锁并重试
                DeviceIoControl(hVolume, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &br, NULL);
            }
        }

        std::cout << "[!] 第 " << i << " 次锁定尝试失败 (Err: " << GetLastError() << ")，正在重试..." << std::endl;
    }

    if (!locked) {
        std::cerr << "[-] 经过多次尝试仍无法锁定卷。请手动关闭资源管理器、杀毒软件或正在读写该盘的 CMD 窗口后再试。" << std::endl;
        return false;
    }
    return true;
}

/**
 * 针对单个记录的智能搬迁逻辑
 */
bool NTFSAnalyzer::RelocateRecordWithPhysical(uint32_t record_index) {
    // 1. 读取记录
    std::vector<uint8_t> record_data;
    if (!GetMftRecord(record_index, record_data)) {
        // 读取失败可能是未使用的记录或 IO 错误，暂时跳过
        return true;
    }

    // 检查记录是否在使用中 (Flags 字段，偏移 22)
    uint16_t flags = *((uint16_t*)(record_data.data() + 22));
    if ((flags & 0x01) == 0) {
        std::cerr << "[-] 记录 #" << record_index << " 正在被使用" << std::endl;
        return true;
    }

    // 2. 调用封装的搬迁逻辑
    RelocationResult result;
    if (!ProcessRecordDataRelocation(record_index, record_data, result)) {
        std::cerr << "[-] 记录 #" << record_index << " 数据搬迁失败" << std::endl;
        return false;
    }

    // 3. 后置处理与事务提交
    if (result.record_modified) {
        // B. 特殊文件 ($MFT) 的身份切换
        if (record_index == 0) {
            std::cout << " >> 正在切换 $MFT 引导指针至 LCN: " << result.new_base_data_lcn << std::endl;
            if (!UpdateBootSector(0x30, result.new_base_data_lcn)) return false;

            this->mft_start_cluster = result.new_base_data_lcn;
            this->mft_run_list.runs.clear(); // 强制下次读取重构映射
            std::cout << " [+] $MFT 自身切换成功。" << std::endl;
        }
        else if (record_index == 1) {
            std::cout << " >> [核心] 检测到 $MFTMirr 搬迁，正在执行镜像同步..." << std::endl;
            if (!UpdateBootSector(0x38, result.new_base_data_lcn)) return false;

            std::cout << " [+] $MFTMirr 切换成功。" << std::endl;
        }

        std::cout << " [+] 记录 #" << record_index << " 处理完成。" << std::endl;
    }

    return true;
}

bool NTFSAnalyzer::ProcessRecordDataRelocation(uint32_t record_index, std::vector<uint8_t>& record_data, RelocationResult& result) {
    auto active_attributes = ParseAllRunListsFromMFTRecord(record_data);
    if (active_attributes.empty()) return true;

    for (auto& attr : active_attributes) {
        bool attr_modified = false;
        // 修改点：直接使用 DataRun 向量，不再需要 MftRun
        std::vector<DataRun> new_runs_vector;

        for (const auto& run : attr.rl.runs) {
            // 修改点：直接使用 run.abs_lcn，不再需要 current_lcn 累加
            uint64_t abs_lcn = run.abs_lcn;

            // 检查越界
            bool need_move = (!run.is_sparse && (abs_lcn >= boundary_lcn || (abs_lcn + run.length) > boundary_lcn));

            if (!need_move) {
                // 修改点：直接存入 DataRun
                new_runs_vector.push_back(run);
            }
            else {
                //std::cout << "[物理搬运] 记录 #" << record_index << " 属性 0x" << std::hex << attr.type << " LCN: " << abs_lcn << std::dec << std::endl;

                uint64_t new_target_lcn = FindContinuousFreeClusters((uint32_t)run.length);
                if (new_target_lcn == 0) return false;

                if (!MigrateLcnRange(abs_lcn, new_target_lcn, run.length)) return false;

                // 立即锁定新空间
                UpdateBitmapOnDisk(new_target_lcn, (uint32_t)run.length, true);

                // 记录旧空间
                result.spaces_to_free.push_back({ abs_lcn, (uint64_t)run.length });

                if (attr.type == 0x80 && new_runs_vector.empty()) {
                    result.new_base_data_lcn = new_target_lcn;
                }

                // 修改点：构造搬迁后的 DataRun 存入绝对地址
                DataRun moved_run = run;
                moved_run.abs_lcn = new_target_lcn;
                moved_run.is_sparse = false;
                new_runs_vector.push_back(moved_run);

                attr_modified = true;
                result.record_modified = true;
            }
        }

        if (attr_modified) {
            // 修改点：EncodeRunList 现在应该接收 std::vector<DataRun>
            std::vector<uint8_t> new_bytes = EncodeRunList(new_runs_vector);
            if (!ApplyRunListUpdate(record_data.data(), attr.type, attr.instance_id, new_bytes)) return false;
        }
    }

    if (result.record_modified) {
        if (!WriteMftRecord(record_index, record_data, result.new_base_data_lcn)) {
            return false;
        }

        for (const auto& space : result.spaces_to_free) {
            UpdateBitmapOnDisk(space.lcn, (uint32_t)space.length, false);
        }
    }

    FlushFileBuffers(hVolume);
    return true;
}


// 辅助：在内存中修改 MFT 前，必须先还原被 USA 替换的原始字节
// 否则 memmove 会把扇区末尾的 USN 哨兵移动到属性中间，导致数据损坏
bool NTFSAnalyzer::UnfixupMftRecord(std::vector<uint8_t>& record_data) {
    if (record_data.size() < 512) return false;

    uint16_t usa_offset = *(uint16_t*)(record_data.data() + 0x04);
    uint16_t usa_count = *(uint16_t*)(record_data.data() + 0x06);

    // 基本校验
    if (usa_count < 1 || usa_offset + usa_count * 2 > record_data.size()) return false;

    uint16_t* usa_array = (uint16_t*)(record_data.data() + usa_offset);
    uint16_t usn = usa_array[0]; // 当前的序列号

    // 遍历每一个扇区 (通常 MFT 记录是 1024 字节，即 2 个扇区)
    // usa_count = 1 (USN) + N (扇区数)
    for (int i = 1; i < usa_count; i++) {
        int sector_offset = i * 512 - 2; // 510, 1022...

        if (sector_offset + 2 > record_data.size()) break;

        uint16_t* sector_footer = (uint16_t*)(record_data.data() + sector_offset);

        // 验证磁盘上的哨兵值是否等于 USN，如果不等，说明读取的数据本身就坏了
        if (*sector_footer != usn) {
            std::cerr << "[-] USA 校验失败：扇区 " << i << " 尾部数据不匹配" << std::endl;
            return false;
        }

        // 【关键步骤】将 USA 数组里保存的原始值，写回扇区末尾
        // 这样整个 buffer 就变成了一个连续的、线性的逻辑数据流
        *sector_footer = usa_array[i];
    }

    return true;
}

// 辅助：修改完成后，重新计算 USN 并设置扇区哨兵，准备写入磁盘
void NTFSAnalyzer::FixupMftRecord(std::vector<uint8_t>& record_data) {
    uint16_t usa_offset = *(uint16_t*)(record_data.data() + 0x04);
    uint16_t usa_count = *(uint16_t*)(record_data.data() + 0x06);
    uint16_t* usa_array = (uint16_t*)(record_data.data() + usa_offset);

    // 1. 递增 USN (Update Sequence Number) 表示这是一次新的写入
    usa_array[0]++;
    uint16_t new_usn = usa_array[0];

    // 2. 将每个扇区末尾的真实数据备份到 USA 数组，并写入新的 USN
    for (int i = 1; i < usa_count; i++) {
        int sector_offset = i * 512 - 2; // 510, 1022...

        if (sector_offset + 2 > record_data.size()) break;

        uint16_t* sector_footer = (uint16_t*)(record_data.data() + sector_offset);

        // 备份当前位置的真实数据
        usa_array[i] = *sector_footer;

        // 写入哨兵 (USN)
        *sector_footer = new_usn;
    }
}


void NTFSAnalyzer::BuildFileIndexCache() {
    std::cout << "\n=== 启动预扫描：构建路径回溯索引 ===" << std::endl;
    mft_cache.clear();

    if (mft_record_count == 0) GetMftRecordCount();

    auto start_time = std::chrono::steady_clock::now();

    // 建议：由于 MFT 记录是物理连续的，
    // 这里如果能实现一个 BatchRead (一次读取几百个 Record) 速度会提升 10 倍以上。
    // 目前先沿用你的 getMFTRecord。
    for (uint64_t i = 0; i < mft_record_count; i++) {
        std::vector<uint8_t> mft_record;
        if (!GetMftRecord(i, mft_record)) continue;

        // 解析 MFT 头部
        const uint16_t flags = *reinterpret_cast<const uint16_t*>(mft_record.data() + 0x16);
        if (!(flags & 0x01)) continue; // 跳过未分配的记录

        // 解析文件名属性
        uint16_t attrs_offset = *reinterpret_cast<const uint16_t*>(mft_record.data() + 0x14);
        const uint8_t* attr_ptr = mft_record.data() + attrs_offset;

        while (attr_ptr + sizeof(AttributeHeader) < mft_record.data() + mft_record.size()) {
            const AttributeHeader* attr = reinterpret_cast<const AttributeHeader*>(attr_ptr);
            if (attr->type == 0xFFFFFFFF) break;

            if (attr->type == 0x30) { // $FILE_NAME
                uint16_t content_offset = *reinterpret_cast<const uint16_t*>(attr_ptr + 0x14);
                const uint8_t* content = attr_ptr + content_offset;

                // NTFS $FILE_NAME 结构：
                // 偏移 0x00 (8字节): 父目录引用 (低 48 位是 Index)
                // 偏移 0x40 (1字节): 文件名长度 (字符数)
                // 偏移 0x41 (1字节): 命名空间 (0: POSIX, 1: Win32, 2: DOS, 3: Win32&DOS)
                // 偏移 0x42 (变长):  文件名 (Unicode)

                uint8_t namespace_type = content[65];
                if (namespace_type != 2) { // 过滤掉纯 DOS 短文件名 (PROGRA~1)
                    MftEntryInfo info;
                    uint64_t parent_ref = *reinterpret_cast<const uint64_t*>(content);
                    info.parent_index = parent_ref & 0xFFFFFFFFFFFFULL;
                    info.is_directory = (flags & 0x02);

                    uint8_t name_len = content[64];
                    const wchar_t* wname = reinterpret_cast<const wchar_t*>(content + 66);
                    info.name.assign(wname, name_len);

                    mft_cache[i] = info;
                    break; // 找到长文件名就处理下一个 Record
                }
            }
            attr_ptr += attr->length;
            if (attr->length == 0) break;
        }

        if (i % 5000 == 0) {
            std::cout << "\r已索引: " << i << " / " << mft_record_count << " ..." << std::flush;
        }
    }

    auto end_time = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
    std::cout << "\n[OK] 索引构建完成，耗时: " << duration.count() << " ms" << std::endl;
}


std::wstring NTFSAnalyzer::GetFullPath(uint64_t index) {
    // 使用动态获取的挂载点，如 "D:\"
    std::wstring drive = this->current_mount_point;
    std::wstring wpath = L"";

    if (index == 5) {
        wpath = L"";
    }
    else {
        uint64_t current = index;
        std::set<uint64_t> visited;
        while (current != 5) {
            if (mft_cache.find(current) == mft_cache.end()) return L"";
            const auto& info = mft_cache[current];

            if (wpath.empty()) wpath = info.name;
            else wpath = info.name + L"\\" + wpath;

            current = info.parent_index;
            if (current == 0 || current == 5 || visited.count(current)) break;
            visited.insert(current);
        }
    }
    return drive + wpath;
}

/**
 * 尝试通过 API (FSCTL_MOVE_FILE) 搬迁记录中的越界 Run
 * 修改点：将原有的相对 offset 逻辑替换为统一的 abs_lcn 逻辑
 */
bool NTFSAnalyzer::RelocateRecordWithApi(uint32_t record_index, int& cnt) {
    // 1. 获取记录并解析 RunList
    std::vector<uint8_t> record_data;
    if (!GetMftRecord(record_index, record_data)) return true;

    // 检查是否在使用中
    uint16_t flags = *((uint16_t*)(record_data.data() + 22));
    if (!(flags & 0x01)) return true;

    auto active_attributes = ParseAllRunListsFromMFTRecord(record_data);
    if (active_attributes.empty()) return true;

    // 2. 预检：是否有任何一个 Run 落在边界外？
    bool has_boundary_issue = false;
    for (const auto& attr : active_attributes) {
        // --- 修改点：移除 current_abs_lcn 累加，直接读取 abs_lcn ---
        for (const auto& run : attr.rl.runs) {
            if (!run.is_sparse && (run.abs_lcn + run.length > this->boundary_lcn)) {
                has_boundary_issue = true;
                break;
            }
        }
        if (has_boundary_issue) break;
    }

    if (!has_boundary_issue) return true; // 全都在安全区，跳过

    // 3. 尝试获取句柄
    std::wstring full_path = GetFullPath(record_index);
    HANDLE h_file = CreateFileW(
        full_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );

    if (h_file == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        std::cout << "[跳过 API] 记录 #" << record_index << " 无法打开 (Err: " << err << ")，将走物理搬迁流程。" << std::endl;
        return false; // 返回失败，触发外部物理搬迁逻辑
    }

    CloseHandle(h_file);

    cnt++;

    // 4. 执行 API 搬迁逻辑
    bool all_moved = true;
    for (auto& attr : active_attributes) {
        std::wstring stream_path = GetFileStreamPath(full_path, attr);

        HANDLE h_stream = CreateFileW(
            stream_path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            NULL
        );

        if (h_stream == INVALID_HANDLE_VALUE) {
            all_moved = false;
            continue;
        }
                // 准备 MOVE_FILE_DATA

        int64_t vcn_offset = 0; // VCN 仍然需要从 0 开始累计（API 要求）

        for (const auto& run : attr.rl.runs) {
            // --- 修改点：直接获取绝对地址 ---
            uint64_t abs_lcn = run.abs_lcn;

            // 如果该段越界
            if (!run.is_sparse && (abs_lcn + run.length > this->boundary_lcn)) {

                // 找安全区的空位
                uint64_t new_target_lcn = FindContinuousFreeClusters((uint32_t)run.length);
                if (new_target_lcn == 0) {
                    std::cerr << "[-] 错误：安全区空间不足" << std::endl;
                    all_moved = false;
                    break;
                }

                MOVE_FILE_DATA move_data;
                move_data.FileHandle = h_stream;
                move_data.StartingVcn.QuadPart = vcn_offset;
                move_data.StartingLcn.QuadPart = (LONGLONG)new_target_lcn;
                move_data.ClusterCount = (DWORD)run.length;

                DWORD bytes_returned = 0;
                if (DeviceIoControl(this->hVolume, FSCTL_MOVE_FILE, &move_data, sizeof(move_data), NULL, 0, &bytes_returned, NULL)) {
                    // 同步内存位图
                    UpdateBitmapInMemory(new_target_lcn, (uint32_t)run.length, true);
                    UpdateBitmapInMemory(abs_lcn, (uint32_t)run.length, false);
                }
                else {
                    DWORD move_err = GetLastError();
                    std::cerr << "  [Fail] VCN " << vcn_offset << " 移动失败, Err: " << move_err << std::endl;
                    all_moved = false;
                }
            }
            vcn_offset += run.length; // 累计 VCN
        }
        CloseHandle(h_stream);
    }

    return all_moved;
}

/**
 * 仅在内存中同步更新位图状态
 * @param start_lcn 起始簇号
 * @param count 簇数量
 * @param set_used true 为置 1 (占用), false 为置 0 (释放)
 */
void NTFSAnalyzer::UpdateBitmapInMemory(uint64_t start_lcn, uint32_t count, bool set_used) {
    for (uint64_t i = 0; i < count; i++) {
        uint64_t current_lcn = start_lcn + i;
        uint64_t byte_idx = current_lcn / 8;
        uint8_t bit_idx = current_lcn % 8;

        if (byte_idx < volume_bitmap.size()) {
            if (set_used)
                volume_bitmap[byte_idx] |= (1 << bit_idx);
            else
                volume_bitmap[byte_idx] &= ~(1 << bit_idx);
        }
    }
}

bool NTFSAnalyzer::RelocateDataInside() {
    std::cout << "\n========== 启动综合缩容流程 ==========" << std::endl;
    std::cout << "[*] 目标边界 (LCN): " << this->boundary_lcn << std::endl;

    // --- 定义计时变量 ---
    auto start_total = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double> duration_api(0);
    std::chrono::duration<double> duration_physical(0);

    // 存储必须进行物理搬迁的 MFT 记录 ID
    std::vector<uint32_t> physical_move_queue;


    int api_move_cnt = 0, physical_move_cnt = 0;

    // --- 阶段 1: 在线 API 扫描与搬迁 ---
    std::cout << "\n--- [阶段 1] 在线 API 搬迁阶段 ---" << std::endl;
    if (!GetMftRecordCount()) return false;

    auto start_api = std::chrono::high_resolution_clock::now(); // 阶段1开始计时

    for (uint32_t i = 0; i < this->mft_record_count; i++) {
        if (i % 2000 == 0) {
            std::cout << "[进度] API 扫描: " << (i * 100 / this->mft_record_count) << "%" << std::endl;
        }

        // 尝试 API 搬迁
        if (!RelocateRecordWithApi(i, api_move_cnt)) {
            physical_move_queue.push_back(i);
        }
    }

    auto end_api = std::chrono::high_resolution_clock::now(); // 阶段1结束
    duration_api = end_api - start_api;
    std::cout << "[+] 阶段 1 完成。耗时: " << std::fixed << std::setprecision(2) << duration_api.count() << "s" << std::endl;
    std::cout << "[+] 待物理处理记录数: " << physical_move_queue.size() << std::endl;

    physical_move_cnt = physical_move_queue.size();

    // --- 阶段 2: 锁定卷并重校准 ---
    std::cout << "\n--- [阶段 2] 锁定卷与位图重校准 ---" << std::endl;

    DWORD bytes_returned = 0;
    // 直接调用封装好的循环重试逻辑
    if (!LockAndDismountVolume(this->volume_guid_path)) {
        return false; // 内部已打印错误信息
    }

    if (!ReadBitmap()) {
        std::cerr << "[-] 锁定状态下获取位图失败。" << std::endl;
        DeviceIoControl(hVolume, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);
        return false;
    }

    // --- 阶段 3: 倒序物理搬迁 ---
    std::cout << "\n--- [阶段 3] 核心记录物理搬迁 (倒序模式) ---" << std::endl;

    auto start_phys = std::chrono::high_resolution_clock::now(); // 阶段3开始计时

    for (auto it = physical_move_queue.rbegin(); it != physical_move_queue.rend(); ++it) {
        uint32_t record_id = *it;
        // std::cout << "[物理搬迁] 处理记录 #" << record_id << "..." << std::endl;

        switch (record_id) {
        case 6:
            RelocateBitmapSpecial();
            break;
        default:
            if (!RelocateRecordWithPhysical(record_id)) {
                std::cerr << "[-] 严重错误：记录 #" << record_id << " 物理搬迁失败！" << std::endl;
                DeviceIoControl(hVolume, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);
                return false;
            }
        }
    }

    auto end_phys = std::chrono::high_resolution_clock::now(); // 阶段3结束
    duration_physical = end_phys - start_phys;

    // --- 阶段 4: 收尾 ---
    if (!FinalizeMftMirrorSync()) {
        std::cerr << "[-] 警告：镜像同步失败。" << std::endl;
    }

    // --- 解锁并汇总时间 ---
    DeviceIoControl(hVolume, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &bytes_returned, NULL);
    auto end_total = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double> duration_total = end_total - start_total;

    std::cout << "\n========== 缩容流程统计 ==========" << std::endl;
    std::cout << "[*] 扫描记录总数: " << this->mft_record_count << std::endl;
    std::cout << "[*] API 阶段处理: " << api_move_cnt << " 个记录" << std::endl;
    std::cout << "[*] 物理阶段处理: " << physical_move_cnt << " 个记录" << std::endl;
    std::cout << "----------------------------------" << std::endl;
    std::cout << "[*] 阶段 1 (API 搬迁) 耗时: " << std::fixed << std::setprecision(3) << duration_api.count() << " 秒" << std::endl;
    std::cout << "[*] 阶段 3 (物理搬迁) 耗时: " << std::fixed << std::setprecision(3) << duration_physical.count() << " 秒" << std::endl;
    std::cout << "[*] 总流程运行耗时: " << duration_total.count() << " 秒" << std::endl;
    std::cout << "==================================" << std::endl;

    return true;
}


/**
 * 特殊处理 $Bitmap (#6) - 全能增强版
 * 功能：
 * 1. 支持标准缩容搬迁（自动寻找空闲位）。
 * 2. 支持 Debug 强制指定位置搬迁（通过 target_percent）。
 * 3. 支持多属性、多 DataRun 的复杂情况。
 * 4. 严格遵守位图操作顺序：占新 -> 放旧 -> 刷盘 -> 搬运。
 */
bool NTFSAnalyzer::RelocateBitmapSpecial(double target_percent) {
    std::cout << "\n========== [特殊流] 开始 $Bitmap (#6) 搬迁 (增强版) ==========" << std::endl;

    // --- 步骤 0: 确定搜索策略 ---
    uint64_t start_search_lcn = 16;
    bool is_force_mode = (target_percent >= 0.0 && target_percent < 1.0);

    if (is_force_mode) {
        start_search_lcn = (uint64_t)(this->total_clusters * target_percent);
        std::cout << "[Bitmap] 模式: 强制搬迁 | 目标起始位置: " << (target_percent * 100)
            << "% (LCN: " << start_search_lcn << ")" << std::endl;
    }
    else {
        std::cout << "[Bitmap] 模式: 缩容搬迁 | 边界 LCN: " << boundary_lcn << std::endl;
    }

    // --- 步骤 1: 读取 MFT #6 ---
    std::vector<uint8_t> rec6;
    if (!GetMftRecord(6, rec6)) return false;

    bool any_modification = false;

    // --- 步骤 2: 解析所有属性 ---
    auto active_attributes = ParseAllRunListsFromMFTRecord(rec6);
    if (active_attributes.empty()) return true;

    // --- 步骤 3: 遍历每一个属性 ---
    for (auto& attr : active_attributes) {
        bool attr_modified = false;
        std::vector<DataRun> new_runs_vector;

        // 遍历该属性下的每一个 DataRun (碎片)
        for (const auto& run : attr.rl.runs) {

            // 判断是否需要搬迁
            // 逻辑：如果是强制模式，或者是缩容模式下越界，且不是稀疏文件 -> 则搬迁
            bool is_out_of_bounds = (run.abs_lcn >= boundary_lcn || (run.abs_lcn + run.length) > boundary_lcn);
            bool need_move = !run.is_sparse && (is_force_mode || is_out_of_bounds);

            if (!need_move) {
                // 无需移动，保留原样
                new_runs_vector.push_back(run);
            }
            else {
                std::cout << "[Bitmap] 发现需搬迁片段 -> 属性: 0x" << std::hex << attr.type
                    << " 原 LCN: " << std::dec << run.abs_lcn << " 长度: " << run.length << std::endl;

                // A. 寻找新家 (传入 start_search_lcn)
                // FindContinuousFreeClusters(长度, 起始搜索位置)
                uint64_t new_target_lcn = 0;
                if (is_force_mode) {
                    new_target_lcn = FindContinuousFreeClusters((uint32_t)run.length, start_search_lcn, false);
                }
                else {
                    new_target_lcn = FindContinuousFreeClusters((uint32_t)run.length, start_search_lcn, true);
                }

                if (new_target_lcn == 0) {
                    std::cerr << "[-] $Bitmap 搬迁失败：在指定区域找不到足够连续空间" << std::endl;
                    return false;
                }

                // B. 【关键步骤：安全更新位图状态】
                // 必须在物理搬运前，让磁盘上的位图文件反映出"新位置被占，旧位置已空"的状态
                // 否则搬运过去的数据本身就是过期的/错误的

                // 3.1 占新
                UpdateBitmapOnDisk(new_target_lcn, (uint32_t)run.length, true);

                // 3.2 放旧 
                // (注意：这是为了解决自我冲突。此时旧数据还在物理扇区上，但在逻辑上标记为空)
                UpdateBitmapOnDisk(run.abs_lcn, (uint32_t)run.length, false);

                // 3.3 强制刷盘
                FlushFileBuffers(hVolume);

                // C. 物理搬运 (Clone)
                std::cout << " -> [物理搬运] " << run.abs_lcn << " => " << new_target_lcn << std::endl;
                if (!MigrateLcnRange(run.abs_lcn, new_target_lcn, run.length)) {
                    std::cerr << "[-] 物理拷贝失败，位图状态可能不一致，请立即执行 chkdsk！" << std::endl;
                    return false;
                }

                // D. 构造新的 DataRun
                DataRun moved_run = run;
                moved_run.abs_lcn = new_target_lcn;
                moved_run.is_sparse = false;
                new_runs_vector.push_back(moved_run);

                attr_modified = true;
                any_modification = true;
            }
        }

        // --- 步骤 4: 如果该属性 RunList 变了，更新 Buffer ---
        if (attr_modified) {
            std::vector<uint8_t> new_bytes = EncodeRunList(new_runs_vector);
            if (!ApplyRunListUpdate(rec6.data(), attr.type, attr.instance_id, new_bytes)) {
                std::cerr << "[-] 更新 MFT 属性列表失败 (Type: 0x" << std::hex << attr.type << ")" << std::endl;
                return false;
            }
        }
    }

    // --- 步骤 5: 提交更改 ---
    if (any_modification) {
        std::cout << "[Bitmap] 提交 MFT 记录 #6 更新..." << std::endl;

        if (!WriteMftRecord(6, rec6)) {
            std::cerr << "[-] MFT #6 写回失败！严重错误！" << std::endl;
            return false;
        }

        // --- 步骤 6: 重新加载内存缓存 ---
        // 这一步至关重要，因为我们刚刚移动了位图文件本身
        std::cout << "[Bitmap] 重新加载卷位图缓存..." << std::endl;
        if (!ReadBitmap()) {
            std::cerr << "[-] 无法重新获取位图，请立即重启检查磁盘！" << std::endl;
            return false;
        }
    }
    else {
        std::cout << "[Bitmap] 无需搬迁。" << std::endl;
    }

    std::cout << "[OK] $Bitmap 处理完成。" << std::endl;
    return true;
}


/**
 * 将 MFT 文件内部的 VCN 转换为磁盘上的绝对 LCN
 * 修改点：直接使用 abs_lcn，不再进行相对偏移累加
 */
uint64_t NTFSAnalyzer::MftVcnToLcn(uint64_t vcn) {
    uint64_t current_vcn = 0;

    for (const auto& run : this->mft_run_list.runs) {
        // 检查目标 VCN 是否落在这个 Run 的范围内
        if (vcn >= current_vcn && vcn < (current_vcn + run.length)) {
            if (run.is_sparse) {
                return 0; // 稀疏簇没有物理 LCN
            }
            // 直接使用绝对基准地址 + 偏移量
            return run.abs_lcn + (vcn - current_vcn);
        }
        current_vcn += run.length;
    }
    return 0; // 未找到
}

bool NTFSAnalyzer::FinalizeMftMirrorSync() {
    std::cout << "\n[收尾] 正在执行 $MFTMirr 最终物理同步..." << std::endl;

    // 1. 获取最新的 MFTMirr 物理位置 (直接从磁盘引导扇区回读最稳妥)
    uint64_t current_mirr_lcn = 0;
    std::vector<uint8_t> boot_sector(512);
    DWORD bytes_read = 0;
    LARGE_INTEGER zero_pos = { 0 };

    SetFilePointerEx(hVolume, zero_pos, NULL, FILE_BEGIN);
    if (!ReadFile(hVolume, boot_sector.data(), 512, &bytes_read, NULL) || bytes_read != 512) {
        std::cerr << "[-] 同步失败：无法读取引导扇区获取 MFTMirr 位置" << std::endl;
        return false;
    }
    // 偏移 0x38 是 MFTMirr 的 LCN
    current_mirr_lcn = *(uint64_t*)(boot_sector.data() + 0x38);

    if (current_mirr_lcn == 0) {
        std::cerr << "[-] 同步失败：引导扇区中的 MFTMirr 地址无效" << std::endl;
        return false;
    }

    // 2. 读取当前主 MFT 的前 4 条记录 (NTFS 标准镜像大小通常为 4KB)
    // 注意：此时类成员 this->mft_start_cluster 必须已经是 RelocateRecordIfNecessary(0) 更新后的值
    uint32_t mirror_size = 4096;
    std::vector<uint8_t> mft_header(mirror_size);
    LARGE_INTEGER mft_pos;
    mft_pos.QuadPart = (uint64_t)this->mft_start_cluster * bytes_per_cluster;

    SetFilePointerEx(hVolume, mft_pos, NULL, FILE_BEGIN);
    if (!ReadFile(hVolume, mft_header.data(), mirror_size, &bytes_read, NULL) || bytes_read != mirror_size) {
        std::cerr << "[-] 同步失败：无法从 LCN " << this->mft_start_cluster << " 读取主 MFT 头部" << std::endl;
        return false;
    }

    // 3. 将这 4 条记录物理覆盖到 MFTMirr 的新位置
    LARGE_INTEGER mirr_pos;
    mirr_pos.QuadPart = current_mirr_lcn * bytes_per_cluster;
    DWORD bytes_written = 0;

    SetFilePointerEx(hVolume, mirr_pos, NULL, FILE_BEGIN);
    if (!WriteFile(hVolume, mft_header.data(), mirror_size, &bytes_written, NULL) || bytes_written != mirror_size) {
        std::cerr << "[-] 同步失败：无法写入镜像数据到 LCN " << current_mirr_lcn << std::endl;
        return false;
    }

    // 4. 强制落盘，确保在解锁卷之前数据已写入物理介质
    FlushFileBuffers(hVolume);

    std::cout << "[+] $MFTMirr 内容已成功与主 $MFT 同步 (镜像地址: LCN " << current_mirr_lcn << ")." << std::endl;
    return true;
}

#define ONE_MB (1024 * 1024)

uint64_t NTFSAnalyzer::AlignToMB(uint64_t offset) {
    // 简单的向下对齐或向上对齐策略，这里采用"四舍五入"或"向下取整"
    // 通常分区起点建议向下对齐以确保不越界，或者向上对齐以确保间隙
    // 这里采用：如果余数大于0，则对其到下一个 1MB (向上对齐)，保证不会侵占前面的空间
    if (offset % ONE_MB == 0) return offset;
    return ((offset / ONE_MB) + 1) * ONE_MB;
}

// 辅助函数：执行 diskpart 脚本
bool ExecuteDiskpartScript(const std::wstring& scriptContent) {
    std::wstring scriptFile = L"dp_temp_script.txt";
    std::wofstream ofs(scriptFile);
    if (!ofs.is_open()) return false;
    ofs << scriptContent;
    ofs.close();

    // 构造命令：diskpart /s dp_temp_script.txt
    std::wstring cmd = L"diskpart /s " + scriptFile;
    int result = _wsystem(cmd.c_str());

    _wunlink(scriptFile.c_str()); // 删除临时脚本
    return result == 0;
}

bool NTFSAnalyzer::ExecutePhysicalPartitionMove(int drive_index, DWORD partition_number, uint64_t target_start_byte) {
    std::cout << "\n[PartitionMover] 初始化物理搬迁作业..." << std::endl;

    // --- 1. 对齐处理 ---
    uint64_t aligned_target = AlignToMB(target_start_byte);
    if (aligned_target != target_start_byte) {
        std::cout << "[!] 提示: 输入的目标位置 " << target_start_byte
            << " 未 1MB 对齐。已自动修正为: " << aligned_target << std::endl;
    }

    // 构建物理路径 \\.\PhysicalDriveX
    std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(drive_index);

    // --- 2. 打开物理磁盘 (直写模式) ---
    HANDLE h_disk = CreateFileW(path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING,
        FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
        NULL);

    if (h_disk == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] 无法打开物理磁盘 (Error: " << GetLastError() << ")。请确认管理员权限。" << std::endl;
        return false;
    }

    DWORD dummy;
    DeviceIoControl(h_disk, FSCTL_ALLOW_EXTENDED_DASD_IO, NULL, 0, NULL, 0, &dummy, NULL);

    // --- 3. 获取分区信息 ---
    const DWORD layout_buffer_size = 32768; // 32KB
    std::vector<BYTE> layout_buffer(layout_buffer_size);

    if (!DeviceIoControl(h_disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, layout_buffer.data(), layout_buffer_size, &dummy, NULL)) {
        std::cerr << "[-] 无法读取分区表 (Error: " << GetLastError() << ")。" << std::endl;
        CloseHandle(h_disk);
        return false;
    }

    DRIVE_LAYOUT_INFORMATION_EX* layout = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(layout_buffer.data());
    PARTITION_INFORMATION_EX* target_part = nullptr;

    // 查找目标分区
    for (DWORD i = 0; i < layout->PartitionCount; ++i) {
        if (layout->PartitionEntry[i].PartitionNumber == partition_number) {
            target_part = &layout->PartitionEntry[i];
            break;
        }
    }

    if (!target_part) {
        std::cerr << "[-] 未找到分区 #" << partition_number << "。" << std::endl;
        CloseHandle(h_disk);
        return false;
    }

    // 获取当前参数
    uint64_t current_start = target_part->StartingOffset.QuadPart;
    uint64_t data_length = target_part->PartitionLength.QuadPart;

    std::cout << " -> 目标磁盘: PhysicalDrive" << drive_index << " | 分区: #" << partition_number << std::endl;
    std::cout << " -> 当前起点: " << current_start << std::endl;
    std::cout << " -> 修正目标: " << aligned_target << std::endl;
    std::cout << " -> 数据长度: " << data_length << " Bytes (" << (data_length / 1024 / 1024) << " MB)" << std::endl;

    if (current_start == aligned_target) {
        std::cout << "[OK] 目标位置与当前位置一致，无需移动。" << std::endl;
        CloseHandle(h_disk);
        return true;
    }

    // --- 4. 准备数据拷贝 ---
    // 判断方向: 
    // aligned_target > current_start => 右移 => 必须倒序拷贝 (Backward)
    // aligned_target < current_start => 左移 => 必须正序拷贝 (Forward)
    bool move_right = (aligned_target > current_start);
    std::cout << "[+] 移动模式: " << (move_right ? "右移 (倒序拷贝)" : "左移 (正序拷贝)") << std::endl;

    // 内存分配: VirtualAlloc 确保内存页对齐 (4KB)，满足 NO_BUFFERING 要求
    const DWORD CHUNK_SIZE = 16 * 1024 * 1024; // 16MB 缓冲区
    void* p_buffer = VirtualAlloc(NULL, CHUNK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p_buffer) {
        std::cerr << "[-] 内存分配失败。" << std::endl;
        CloseHandle(h_disk);
        return false;
    }

    uint64_t bytes_processed = 0;
    DWORD bytes_io;
    LARGE_INTEGER li_read, li_write;

    //std::cout << "[Step] 开始搬运数据..." << std::endl;

    // --- 计时开始 ---
    auto start_time = std::chrono::high_resolution_clock::now();

    // --- 5. 循环拷贝 ---
    while (bytes_processed < data_length) {
        DWORD current_chunk = (DWORD)min((uint64_t)CHUNK_SIZE, data_length - bytes_processed);

        uint64_t read_offset, write_offset;

        if (move_right) {
            // [倒序逻辑] 从末尾向前计算
            // 假设总长100，已处理0，块10。读取区间 [90, 100)
            uint64_t offset_from_end = bytes_processed + current_chunk;
            read_offset = current_start + data_length - offset_from_end;
            write_offset = aligned_target + data_length - offset_from_end;
        }
        else {
            // [正序逻辑] 从头向后计算
            read_offset = current_start + bytes_processed;
            write_offset = aligned_target + bytes_processed;
        }

        // 读
        li_read.QuadPart = read_offset;
        if (!SetFilePointerEx(h_disk, li_read, NULL, FILE_BEGIN) ||
            !ReadFile(h_disk, p_buffer, current_chunk, &bytes_io, NULL)) {
            std::cerr << "\n[-] 致命错误: 读取失败 @ " << read_offset << " Err: " << GetLastError() << std::endl;
            VirtualFree(p_buffer, 0, MEM_RELEASE);
            CloseHandle(h_disk);
            return false;
        }

        // 写
        li_write.QuadPart = write_offset;
        if (!SetFilePointerEx(h_disk, li_write, NULL, FILE_BEGIN) ||
            !WriteFile(h_disk, p_buffer, current_chunk, &bytes_io, NULL)) {
            std::cerr << "\n[-] 致命错误: 写入失败 @ " << write_offset << " Err: " << GetLastError() << std::endl;
            VirtualFree(p_buffer, 0, MEM_RELEASE);
            CloseHandle(h_disk);
            return false;
        }

        bytes_processed += current_chunk;

        // 简易进度条 (此处假设 ONE_MB 已在外部定义，通常为 1024 * 1024)
        if (bytes_processed % (64 * 1024 * 1024) == 0 || bytes_processed == data_length) {
            float percent = (float)bytes_processed * 100.0f / data_length;
            //std::cout << "\r进度: " << std::fixed << std::setprecision(1) << percent << "% " << std::flush;
        }
    }

    // --- 计时结束并打印统计信息 ---
    auto end_time = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double> elapsed_seconds = end_time - start_time;
    double total_mb = static_cast<double>(data_length) / (1024.0 * 1024.0);
    double avg_speed = total_mb / elapsed_seconds.count();

    std::cout << "\n[+] 数据搬运完成。" << std::endl;
    std::cout << "-------------------------------------------" << std::endl;
    std::cout << " 搬运耗时统计:" << std::endl;
    std::cout << " -> 总搬运量: " << std::fixed << std::setprecision(2) << total_mb << " MB" << std::endl;
    std::cout << " -> 整体用时: " << std::fixed << std::setprecision(3) << elapsed_seconds.count() << " 秒" << std::endl;
    std::cout << " -> 平均速度: " << std::fixed << std::setprecision(2) << avg_speed << " MB/s" << std::endl;
    std::cout << "-------------------------------------------" << std::endl;

    VirtualFree(p_buffer, 0, MEM_RELEASE);

    // --- 6. 更新分区表 (GPT) ---
    std::cout << "[Step] 正在更新分区表..." << std::endl;

    // 关键：修改内存中的 layout 结构体
    target_part->StartingOffset.QuadPart = aligned_target;
    target_part->RewritePartition = TRUE; // 强制标记重写

    // 计算结构体总大小
    DWORD set_info_size = FIELD_OFFSET(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) +
        layout->PartitionCount * sizeof(PARTITION_INFORMATION_EX);

    if (!DeviceIoControl(h_disk, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, layout, set_info_size, NULL, 0, &dummy, NULL)) {
        std::cerr << "[-] 分区表更新失败 (Error: " << GetLastError() << ")。" << std::endl;
        std::cerr << "[!!!] 警告: 数据已移动但分区表未更新，磁盘可能显示为 RAW。请立即手动恢复分区表！" << std::endl;
        CloseHandle(h_disk);
        return false;
    }

    // 强制系统刷新
    DeviceIoControl(h_disk, IOCTL_DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, &dummy, NULL);

    CloseHandle(h_disk);

    if (this->hVolume != INVALID_HANDLE_VALUE) {
        CloseHandle(this->hVolume);
        this->hVolume = INVALID_HANDLE_VALUE;
    }


    // --- 7. 通过 Diskpart 强制挂载盘符 ---
    if (!this->current_mount_point.empty() && this->current_mount_point.length() >= 2) {
        wchar_t letter = this->current_mount_point[0];

        // 1. 先发制人：从内核挂载表中移除该盘符的所有旧关联
        // 注意：DeleteVolumeMountPointW 成功与否不重要（如果之前已掉线会返回失败）
        DeleteVolumeMountPointW(this->current_mount_point.c_str());

        // 2. 稍微缓冲，确保挂载管理器处理完删除请求
        Sleep(300);

        // 3. 构建脚本
        // 技巧：在 assign 之前加一个 rescan 可以提高在 VDS 层的可见性
        std::wstring dpScript = L"rescan\n"
            L"select disk " + std::to_wstring(drive_index) + L"\n" +
            L"select partition " + std::to_wstring(partition_number) + L"\n" +
            L"assign letter=" + letter + L"\n";

        if (ExecuteDiskpartScript(dpScript)) {
            std::cout << "[SUCCESS] Diskpart 挂载指令执行成功，盘符已上线。" << std::endl;
        }
        else {
            // 如果失败，通常是因为分区虽然移动了，但文件系统还没被系统识别，
            // 这种情况下磁盘管理里看分区是正常的，只需手动点一下分配即可。
            std::cerr << "[!] 警告: Diskpart 执行返回异常。" << std::endl;
        }
    }
    
    std::cout << "[SUCCESS] 物理分区搬迁成功！新起点: " << aligned_target << std::endl;
    return true;
}

/**
 * 计算使分区右对齐的新起点偏移量
 * @param drive_index 物理磁盘号
 * @param partition_number 分区号
 * @return 1MB对齐后的新物理起点字节偏移
 */
uint64_t NTFSAnalyzer::CalculateRightAlignedStart(int drive_index, DWORD partition_number) {
    std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(drive_index);
    HANDLE hDisk = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

    if (hDisk == INVALID_HANDLE_VALUE) return 0;

    const DWORD buf_size = 16384;
    std::vector<BYTE> buffer(buf_size);
    DWORD bytes_ret;

    if (!DeviceIoControl(hDisk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, buffer.data(), buf_size, &bytes_ret, NULL)) {
        CloseHandle(hDisk);
        return 0;
    }

    DRIVE_LAYOUT_INFORMATION_EX* layout = (DRIVE_LAYOUT_INFORMATION_EX*)buffer.data();
    uint64_t target_start = 0;

    for (DWORD i = 0; i < layout->PartitionCount; i++) {
        auto& part = layout->PartitionEntry[i];
        if (part.PartitionNumber == partition_number) {
            uint64_t current_length = part.PartitionLength.QuadPart;

            // 计算理想起点
            target_start = this->original_partition_end_offset - current_length;

            // 1MB 对齐修正 (向下对齐，确保右边界不会超过原边界)
            target_start = (target_start / (1024 * 1024)) * (1024 * 1024);

            break;
        }
    }

    CloseHandle(hDisk);
    return target_start;
}


bool NTFSAnalyzer::ReadPartition(int drive_index, DWORD partition_number) {
    std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(drive_index);

    // 打开物理磁盘句柄
    HANDLE hDisk = CreateFileW(path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, 0, NULL);

    if (hDisk == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] 无法打开物理磁盘获取布局。错误代码: " << GetLastError() << std::endl;
        return false;
    }

    const DWORD buffer_size = 32768; // 32KB 缓冲区
    std::vector<BYTE> buffer(buffer_size);
    DWORD bytes_returned = 0;

    // 获取驱动器布局
    BOOL result = DeviceIoControl(hDisk,
        IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
        NULL, 0,
        buffer.data(), buffer_size,
        &bytes_returned,
        NULL);

    if (!result) {
        std::cerr << "[-] 获取磁盘布局失败。错误代码: " << GetLastError() << std::endl;
        CloseHandle(hDisk);
        return false;
    }

    DRIVE_LAYOUT_INFORMATION_EX* layout = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(buffer.data());
    bool found = false;

    for (DWORD i = 0; i < layout->PartitionCount; ++i) {
        PARTITION_INFORMATION_EX& part = layout->PartitionEntry[i];

        // 匹配分区号
        if (part.PartitionNumber == partition_number) {
            // 起始偏移, 分区长度, 结束偏移
            original_partition_start_offset = part.StartingOffset.QuadPart;
            original_partition_length = part.PartitionLength.QuadPart;
            original_partition_end_offset = part.StartingOffset.QuadPart + part.PartitionLength.QuadPart;
            found = true;
            break;
        }
    }

    if (!found) {
        std::cerr << "[-] 未在磁盘 " << drive_index << " 上找到分区号: " << partition_number << std::endl;
    }

    CloseHandle(hDisk);
    return found;
}

void NTFSAnalyzer::SetPartition(uint64_t start_offset, uint64_t total_length) {
    this->original_partition_start_offset = start_offset;
    this->original_partition_length = total_length;

    std::cout << "[Info] 已手动设置还原基准点: Offset=" << start_offset
        << ", Length=" << total_length << std::endl;
}


/**
 * 构造 NTFS 命名流路径 (API 兼容版)
 * 格式: FullPath:StreamName:$TypeName
 * 例如: D:\file.txt:Zone.Identifier:$DATA
 */
std::wstring NTFSAnalyzer::GetFileStreamPath(const std::wstring& base_w_path, const AttributeRunInfo& attr) {
    auto it = this->attr_map.find(attr.type);
    if (it == this->attr_map.end()) return L"";

    std::wstring type_name = it->second;

    // --- 关键过滤逻辑 ---
    // 即使在 AttrDef 中找到了名字，以下属性在 Win32 API 中也是无法通过流路径打开的：
    // 0x10, 0x30, 0x50 ($SECURITY_DESCRIPTOR) 等
    if (attr.type == 0x10 || attr.type == 0x30 || attr.type == 0x50) {
        return L""; // 强制返回空，触发物理搬迁逻辑
    }

    std::wstring stream_path = base_w_path;
    stream_path += L":";
    if (!attr.stream_name.empty()) {
        stream_path += attr.stream_name;
    }
    stream_path += L":" + type_name;

    return stream_path;
}

bool NTFSAnalyzer::ReadAttrDef() {
    std::cout << "\n=== 初始化属性定义映射 (从 $AttrDef #4) ===" << std::endl;

    // 1. 获取 MFT #4 记录
    std::vector<uint8_t> rec4;
    if (!GetMftRecord(4, rec4)) {
        std::cerr << "[-] 无法读取 MFT #4 记录" << std::endl;
        return false;
    }

    // 2. 找到 $DATA 属性
    auto active_attributes = ParseAllRunListsFromMFTRecord(rec4);
    AttributeRunInfo* attr_def_data = nullptr;
    for (auto& attr : active_attributes) {
        if (attr.type == 0x80) { // $DATA
            attr_def_data = &attr;
            break;
        }
    }

    if (!attr_def_data) {
        std::cerr << "[-] 未在 MFT #4 中找到 $DATA 属性" << std::endl;
        return false;
    }

    // 3. 准备缓冲区读取数据
    uint64_t total_bytes = 0;
    for (const auto& run : attr_def_data->rl.runs) {
        total_bytes += run.length * bytes_per_cluster;
    }

    std::vector<uint8_t> buffer(total_bytes);
    uint64_t buffer_offset = 0;
    // --- 修改点：移除了 int64_t current_lcn = 0; ---

    for (const auto& run : attr_def_data->rl.runs) {
        // --- 修改点：直接使用 run.abs_lcn ---
        uint64_t run_byte_count = run.length * bytes_per_cluster;

        if (!run.is_sparse) {
            LARGE_INTEGER pos;
            // 使用绝对地址进行物理定位
            pos.QuadPart = run.abs_lcn * bytes_per_cluster;

            if (SetFilePointerEx(hVolume, pos, NULL, FILE_BEGIN)) {
                DWORD read = 0;
                ReadFile(hVolume, buffer.data() + buffer_offset, (DWORD)run_byte_count, &read, NULL);
            }
        }
        buffer_offset += run_byte_count;
    }

    // 4. 解析缓冲区并填充 Map (逻辑保持不变)
    this->attr_map.clear();
    const size_t entry_size = 160;

    for (size_t offset = 0; offset + entry_size <= buffer.size(); offset += entry_size) {
        ATTR_DEF_ENTRY* entry = reinterpret_cast<ATTR_DEF_ENTRY*>(buffer.data() + offset);

        if (entry->type_id == 0) break;

        std::wstring name_str(entry->name);
        this->attr_map[entry->type_id] = name_str;
    }

    std::cout << "[+] 成功加载 " << attr_map.size() << " 条属性定义。" << std::endl;
    return !attr_map.empty();
}

/**
 * 诊断并打印指定 MFT 记录的详细信息
 * @param record_num MFT 记录号
 */
void NTFSAnalyzer::PrintMftRecordDiagnostics(uint64_t record_num) {
    std::vector<uint8_t> mft_record;
    if (!GetMftRecord(record_num, mft_record)) {
        std::cerr << "[MFT #" << record_num << "] 读取失败。" << std::endl;
        return;
    }

    auto attr_list = ParseAllRunListsFromMFTRecord(mft_record);
    auto filename = ParseFilenameFromMftRecord(mft_record);

    std::cout << "[MFT #" << record_num << "] 文件名：" << filename << std::endl;
    std::cout << "[MFT #" << record_num << "] 发现 " << attr_list.size() << " 个非常驻属性" << std::endl;

    if (attr_list.empty()) {
        std::cout << "  (全部属性均为常驻，或无数据属性)" << std::endl;
    }
    else {
        for (const auto& attr : attr_list) {
            std::string s_name = WStringToString(attr.stream_name);

            std::cout << "  > 属性类型: 0x" << std::hex << attr.type << std::dec;
            if (!s_name.empty()) {
                std::cout << " (流名: " << s_name << ")";
            }
            std::cout << " | 记录内偏移: 0x" << std::hex << attr.original_offset << std::dec << std::endl;

            // 打印 RunList 详情
            attr.rl.Print();
        }
    }
    std::cout << std::string(60, '-') << std::endl;
}

// 1. 十六进制 Dump 工具（带偏移量，方便看 1024 字节结构）
void DumpMFTBinary(const std::string& title, const uint8_t* data, size_t size) {
    std::cout << "\n=== [Binary Dump: " << title << "] ===" << std::endl;
    for (size_t i = 0; i < size; i++) {
        if (i % 16 == 0) std::printf("\n%04zX: ", i);
        std::printf("%02X ", data[i]);
        if (i % 16 == 7) std::printf("  "); // 中间留白方便观察
    }
    std::cout << "\n==========================================\n" << std::endl;
}

// 2. RunList 字节流解析显示
void DumpRunListBytes(const std::string& label, const std::vector<uint8_t>& rl_bytes) {
    std::cout << "[RL Bytes] " << label << ": ";
    for (uint8_t b : rl_bytes) std::printf("%02X ", b);
    std::cout << " (Size: " << rl_bytes.size() << ")" << std::endl;
}

/**
 * [测试专用] 强制搬迁记录到分区末尾（严格模仿正式搬迁逻辑）
 * 修改点：统一使用 abs_lcn，移除相对偏移累加和 MftRun 依赖
 */
bool NTFSAnalyzer::MoveRecordForce(uint32_t record_index, double target_percent) {
    if (target_percent < 0.0 || target_percent >= 1.0) target_percent = 0.9;

    if (record_index == 6) {
        std::cout << "[Debug] 检测到目标为 $Bitmap (#6)，转交 RelocateBitmapSpecial 处理..." << std::endl;
        return RelocateBitmapSpecial(target_percent);
    }

    uint64_t start_search_lcn = (uint64_t)(this->total_clusters * target_percent);

    // 1. 读取记录
    std::vector<uint8_t> record_data;
    if (!GetMftRecord(record_index, record_data)) return false;

    // 检查是否在使用中
    uint16_t flags = *((uint16_t*)(record_data.data() + 22));
    if ((flags & 0x01) == 0) return true;

    // 2. 准备事务上下文
    RelocationResult result;
    auto active_attributes = ParseAllRunListsFromMFTRecord(record_data);
    if (active_attributes.empty()) return true;


    // 【插入 1】打印修改前的原始 MFT 记录

    for (auto& attr : active_attributes) {
        bool attr_modified = false;
        // 修改点：直接使用 DataRun 向量
        std::vector<DataRun> new_runs_vector;

        for (const auto& run : attr.rl.runs) {
            // 修改点：直接获取绝对 LCN
            uint64_t abs_lcn = run.abs_lcn;

            if (run.is_sparse) {
                new_runs_vector.push_back(run);
                continue;
            }

            // --- 核心物理搬迁逻辑 ---

            // A. 寻找新空间
            uint64_t new_target_lcn = FindContinuousFreeClusters((uint32_t)run.length, start_search_lcn, false);
            if (new_target_lcn == 0) {
                std::cerr << "[-] 错误：末尾区域无足够连续空间" << std::endl;
                return false;
            }

            std::cout << "[物理搬运] 记录 #" << record_index << " 属性 0x" << std::hex << attr.type
                << " LCN: " << abs_lcn << " -> " << new_target_lcn << std::dec << std::endl;

            // B. 物理搬运数据
            if (!MigrateLcnRange(abs_lcn, new_target_lcn, run.length)) return false;

            // C. 立即锁定新空间
            UpdateBitmapOnDisk(new_target_lcn, (uint32_t)run.length, true);

            // D. 记录旧空间待释放
            result.spaces_to_free.push_back({ abs_lcn, (uint64_t)run.length });

            // E. 记录 $MFT/$MFTMirr 的基准 LCN
            if (attr.type == 0x80 && new_runs_vector.empty()) {
                result.new_base_data_lcn = new_target_lcn;
            }

            // 修改点：构造新的 DataRun
            DataRun moved_run = run;
            moved_run.abs_lcn = new_target_lcn;
            moved_run.is_sparse = false;

            new_runs_vector.push_back(moved_run);
            attr_modified = true;
            result.record_modified = true;
        }

        if (attr_modified) {
            // 修改点：使用接收 DataRun 的 EncodeRunList
            std::vector<uint8_t> new_bytes = EncodeRunList(new_runs_vector);
            // 【插入 2】打印编码后的 RunList 字节流
            //std::cout << "[Debug] Attribute 0x" << std::hex << attr.type << " Info:" << std::dec << std::endl;
            //DumpRunListBytes("New Encoded RL", new_bytes);
            if (!ApplyRunListUpdate(record_data.data(), attr.type, attr.instance_id, new_bytes)) return false;
        }
    }

    // 3. 事务提交：写回 MFT 并更新指针 (逻辑保持不变)
    if (result.record_modified) {
        // 【插入 3】打印 ApplyRunListUpdate 之后、写回磁盘前的 MFT 记录
        // 此时数据已经过 Unfixup -> Modify -> Fixup
        //DumpMFTBinary("Modified MFT Record After Fixup (Final)", record_data.data(), 1024);

        if (!WriteMftRecord(record_index, record_data, result.new_base_data_lcn)) {
            return false;
        }

        if (record_index == 0) {
            std::cout << " >> 正在更新 $MFT 引导指针..." << std::endl;
            if (!UpdateBootSector(0x30, result.new_base_data_lcn)) return false;
            this->mft_start_cluster = result.new_base_data_lcn;
            this->mft_run_list.runs.clear();
        }
        else if (record_index == 1) {
            std::cout << " >> 正在更新 $MFTMirr 引导指针..." << std::endl;
            if (!UpdateBootSector(0x38, result.new_base_data_lcn)) return false;
        }

        for (const auto& space : result.spaces_to_free) {
            UpdateBitmapOnDisk(space.lcn, (uint32_t)space.length, false);
        }
    }

    FlushFileBuffers(hVolume);
    return true;
}

/**
 * [API 方式] 将指定文件及其所有属性流强制搬迁至磁盘指定百分比后的区域
 * 修改点：统一使用 abs_lcn，移除相对偏移累加逻辑
 */
bool NTFSAnalyzer::MoveRecodeWithApi(const std::wstring& full_path, double target_percent) {
    if (target_percent < 0.0 || target_percent >= 1.0) target_percent = 0.9;
    uint64_t start_search_lcn = (uint64_t)(this->total_clusters * target_percent);

    // 1. 获取文件的 MFT 记录索引
    uint32_t record_index = this->GetFileRecordIndexByPath(full_path);
    if (record_index == 0xFFFFFFFF) {
        std::cerr << "[-] 错误：找不到文件路径对应的 MFT 记录: " << std::endl;
        return false;
    }
    else {
        std::cout << "MFT记录号: " << record_index << std::endl;
    }

    // 2. 获取记录并解析所有属性流
    std::vector<uint8_t> record_data;
    if (!GetMftRecord(record_index, record_data)) return false;

    auto active_attributes = ParseAllRunListsFromMFTRecord(record_data);
    if (active_attributes.empty()) return true;

    std::cout << "\n[API 强制搬迁] 目标: " << (target_percent * 100) << "% 之后" << std::endl;

    bool all_moved = true;

    // 3. 遍历文件的每一个属性流进行搬迁
    for (auto& attr : active_attributes) {
        std::wstring stream_path = GetFileStreamPath(full_path, attr);

        HANDLE h_stream = CreateFileW(
            stream_path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            NULL
        );

        if (h_stream == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            std::cerr << "  [-] 无法打开流: " << std::hex << attr.type << std::dec
                << " (Err: " << err << "), 跳过此流。" << std::endl;
            all_moved = false;
            continue;
        }

        int64_t vcn_offset = 0; // VCN 是文件内部逻辑偏移，必须累加
        // --- 修改点：移除了 current_lcn_offset = 0 ---

        for (const auto& run : attr.rl.runs) {
            // --- 修改点：直接获取绝对 LCN ---
            uint64_t abs_lcn = run.abs_lcn;

            // 稀疏运行不需要物理搬迁
            if (run.is_sparse) {
                vcn_offset += run.length;
                continue;
            }

            // --- 核心逻辑：强制寻找目标区域的新空间 ---
            uint64_t new_target_lcn = FindContinuousFreeClusters((uint32_t)run.length, start_search_lcn, false);

            if (new_target_lcn == 0) {
                std::cerr << "  [-] 目标区域无足够空间 (需要: " << run.length << " 簇)" << std::endl;
                all_moved = false;
                break;
            }

            // 检查：如果当前已经在目标区域之后，可以选择不搬
            if (abs_lcn >= start_search_lcn) {
                vcn_offset += run.length;
                continue;
            }

            // 准备搬迁数据
            MOVE_FILE_DATA move_data;
            move_data.FileHandle = h_stream;
            move_data.StartingVcn.QuadPart = vcn_offset;
            move_data.StartingLcn.QuadPart = (LONGLONG)new_target_lcn;
            move_data.ClusterCount = (DWORD)run.length;

            DWORD bytes_returned = 0;
            if (DeviceIoControl(this->hVolume, FSCTL_MOVE_FILE, &move_data, sizeof(move_data), NULL, 0, &bytes_returned, NULL)) {
                std::cout << "  [OK] 流:0x" << std::hex << attr.type << std::dec
                    << " | VCN:" << vcn_offset << " -> LCN:" << new_target_lcn << std::endl;

                // --- 内存位图同步 ---
                UpdateBitmapInMemory(new_target_lcn, (uint32_t)run.length, true);
                UpdateBitmapInMemory(abs_lcn, (uint32_t)run.length, false);
            }
            else {
                DWORD move_err = GetLastError();
                std::cerr << "  [Fail] VCN:" << vcn_offset << " 搬迁失败, Err: " << move_err << std::endl;
                all_moved = false;
            }

            vcn_offset += run.length;
        }

        CloseHandle(h_stream);
    }

    if (all_moved) {
        std::cout << "[+] 文件全部流已强制搬迁至目标区域。" << std::endl;
    }

    FlushFileBuffers(this->hVolume);
    return all_moved;
}


uint32_t NTFSAnalyzer::GetFileRecordIndexByPath(const std::wstring& full_path) {
    // 1. 获取文件句柄
    // 注意：必须使用 FILE_FLAG_BACKUP_SEMANTICS 以便能打开目录
    HANDLE h_file = CreateFileW(
        full_path.c_str(),
        0, // 只需要读取元数据，不需要访问权
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );

    if (h_file == INVALID_HANDLE_VALUE) {
        // std::cerr << "[-] 无法获取路径句柄: " << GetLastError() << std::endl;
        return 0xFFFFFFFF;
    }

    // 2. 获取文件信息
    BY_HANDLE_FILE_INFORMATION file_info;
    if (!GetFileInformationByHandle(h_file, &file_info)) {
        CloseHandle(h_file);
        return 0xFFFFFFFF;
    }

    CloseHandle(h_file);

    // 3. 提取 MFT 索引
    // 在 NTFS 中，nFileIndexLow 和 nFileIndexHigh 组成了 64 位的 File ID
    // 其中低 48 位通常是 MFT Record Index，高 16 位是 Sequence Number
    // 我们只需要低位部分的索引
    uint64_t file_id = ((uint64_t)file_info.nFileIndexHigh << 32) | (uint64_t)file_info.nFileIndexLow;
    uint32_t mft_index = (uint32_t)(file_id & 0xFFFFFFFFFFFFULL);

    return mft_index;
}

/**
 * 执行逻辑扩展：利用已保存的原始长度恢复分区大小
 */
bool NTFSAnalyzer::ExecuteLogicalExtend() {
    // 1. 检查是否有记录原始长度
    if (this->original_partition_length == 0) {
        std::cerr << "[-] 错误：没有找到原始分区长度记录，无法执行扩展。" << std::endl;
        return false;
    }

    Sleep(2000);

    // 2. 关闭当前句柄，确保 diskpart 拥有独占访问权
    if (hVolume != INVALID_HANDLE_VALUE) {
        CloseHandle(hVolume);
        hVolume = INVALID_HANDLE_VALUE;
    }

    // 3. 构造标识符（盘符或 GUID）
    std::string volume_identifier;
    if (this->current_mount_point.length() >= 2 && this->current_mount_point[1] == ':') {
        volume_identifier = (char)this->current_mount_point[0];
    }
    else {
        volume_identifier = WStringToString(volume_guid_path);
        if (volume_identifier.back() != '\\') volume_identifier += '\\';
    }

    // 4. 执行扩展逻辑
    // 注意：既然物理上已经搬回去了，直接调用 extend 命令
    // 它会自动把右侧“空”出来的未分配空间吸纳回来
    std::cout << "[!] 正在执行逻辑扩展 (恢复原始大小)..." << std::endl;

    std::string command = "select volume " + volume_identifier + "\n" +
        "extend\n" +
        "exit\n";

    FILE* pipe = _popen("diskpart", "w");
    if (!pipe) {
        std::cerr << "[-] 无法启动 diskpart。" << std::endl;
        return false;
    }

    fwrite(command.c_str(), 1, command.size(), pipe);
    int result = _pclose(pipe);

    if (result == 0) {
        std::cout << "[+] diskpart 逻辑扩展成功。" << std::endl;
        return true;
    }
    else {
        std::cerr << "[-] diskpart 扩展失败，返回码: " << result << std::endl;
        return false;
    }
}

/**
 * 检查指定 LCN 范围在位图中的实际占用情况
 * @param start_lcn 起始簇号
 * @param count 簇数量
 */
void NTFSAnalyzer::CheckClusterBitmapStatus(uint64_t start_lcn, uint32_t count) {
    std::cout << "\n[位图状态检查] 目标范围: LCN " << start_lcn
        << " 至 " << (start_lcn + count - 1)
        << " (共 " << count << " 簇)" << std::endl;

    if (volume_bitmap.empty()) {
        std::cerr << "[-] 错误：内存位图为空，请先调用 GetVolumeBitmap()" << std::endl;
        return;
    }

    uint32_t used_count = 0;
    uint32_t free_count = 0;

    for (uint64_t i = 0; i < count; i++) {
        uint64_t current_lcn = start_lcn + i;
        uint64_t byte_idx = current_lcn / 8;
        uint8_t bit_idx = current_lcn % 8;

        bool is_used = false;
        if (byte_idx < volume_bitmap.size()) {
            // 检查对应位是否为 1
            is_used = (volume_bitmap[byte_idx] & (1 << bit_idx)) != 0;
        }
        else {
            std::cerr << " [!] 警告：LCN " << current_lcn << " 超出位图边界" << std::endl;
            continue;
        }

        if (is_used) used_count++;
        else free_count++;

        // 如果范围较小，可以打印每个簇的具体状态用于调试
        if (count <= 64) {
            std::cout << "  LCN " << current_lcn << ": " << (is_used ? "[占用]" : "[空闲]") << std::endl;
        }
    }

    std::cout << "--- 统计结果 ---" << std::endl;
    std::cout << "[+] 占用 (1): " << used_count << " 簇" << std::endl;
    std::cout << "[+] 空闲 (0): " << free_count << " 簇" << std::endl;

    if (used_count > 0 && free_count > 0) {
        std::cout << "[!] 警告：该范围存在状态不一致（部分占用，部分空闲）" << std::endl;
    }
}

/**
 * 扫描并打印所有含有越界簇(LCN > Target)的 MFT 记录
 * @param target_size_gb 目标缩容到的 GB 大小
 */
void NTFSAnalyzer::ScanAndPrintOutOfRangeRecords(double target_size_gb) {
    uint64_t target_lcn = (uint64_t)(target_size_gb * 1024 * 1024 * 1024) / bytes_per_cluster;

    std::cout << "\n========== 越界记录扫描 (目标边界 LCN: " << target_lcn << ") ==========" << std::endl;

    if (!GetMftRecordCount()) return;

    uint32_t out_of_range_count = 0;

    for (uint32_t i = 0; i < this->mft_record_count; i++) {
        std::vector<uint8_t> record_data;
        if (!GetMftRecord(i, record_data)) continue;

        // 检查记录是否在使用中
        uint16_t flags = *((uint16_t*)(record_data.data() + 22));
        if (!(flags & 0x01)) continue;

        auto active_attributes = ParseAllRunListsFromMFTRecord(record_data);

        bool record_has_issue = false;
        std::vector<std::string> issue_details;

        for (const auto& attr : active_attributes) {
            for (const auto& run : attr.rl.runs) {
                // 如果是非稀疏 Run 且 结尾超过了目标 LCN
                if (!run.is_sparse && (run.abs_lcn + run.length > target_lcn)) {
                    record_has_issue = true;

                    // 记录一下具体是哪个属性的哪个 Run 越界了
                    std::string detail = "  [Attr: 0x" + std::to_string(attr.type) + "] " +
                        "Run LCN: " + std::to_string(run.abs_lcn) +
                        " (End: " + std::to_string(run.abs_lcn + run.length) +
                        ", Len: " + std::to_string(run.length) + ")";
                    issue_details.push_back(detail);
                }
            }
        }

        if (record_has_issue) {
            out_of_range_count++;
            std::wstring w_name = GetFullPath(i);
            std::string name(w_name.begin(), w_name.end());

            std::cout << "[#] MFT 记录 #" << i << " | 文件: " << (name.empty() ? "(未知)" : name) << std::endl;
            for (const auto& d : issue_details) {
                std::cout << d << std::endl;
            }
        }
    }

    std::cout << "----------------------------------------------------" << std::endl;
    std::cout << "[扫描完成] 共发现 " << out_of_range_count << " 个越界记录。" << std::endl;
}


void NTFSAnalyzer::ListRelocationCandidates() {
    // 1. 核心记录强制输出 (确保脚本总能测试核心搬迁)
    std::set<uint32_t> core_ids = { 0, 1, 2, 4, 5, 9, 10};
    for (uint32_t cid : core_ids) {
        std::cout << "CORE:" << cid << std::endl;
    }

    if (!GetMftRecordCount()) {
        std::cout << "GetMftRecordCount failed!" << std::endl;
    }

    // 2. 均匀随机抽取普通记录
    if (this->mft_record_count <= 12) return;

    uint32_t target_count = 50; // 我们想找 50 个普通文件
    uint32_t scan_range = (uint32_t)this->mft_record_count - 12;
    uint32_t step = scan_range / target_count;
    if (step == 0) step = 1;

    srand((unsigned int)time(NULL));

    for (uint32_t i = 0; i < target_count; i++) {
        // 在每一个步长范围内随机选一个起点
        uint32_t bucket_start = 12 + (i * step);
        uint32_t bucket_end = bucket_start + step;
        if (bucket_end > mft_record_count) bucket_end = (uint32_t)mft_record_count;

        // 在这个桶里尝试寻找一个有 RL 的记录
        // 尝试 10 次随机抽样，找不到就跳过这个桶
        for (int retry = 0; retry < 10; retry++) {
            uint32_t test_idx = bucket_start + (rand() % (bucket_end - bucket_start));

            std::vector<uint8_t> record_data;
            if (!GetMftRecord(test_idx, record_data)) continue;

            // 检查使用标志
            uint16_t flags = *(uint16_t*)(record_data.data() + 22);
            if (!(flags & 0x01)) continue;

            // 调用你已有的 ParseAllRunListsFromMFTRecord
            // 只要 active_attributes 不为空，就说明它有物理簇(RL)
            auto active_attributes = ParseAllRunListsFromMFTRecord(record_data);
            if (!active_attributes.empty()) {
                std::cout << "USER:" << test_idx << std::endl;
                break; // 桶内找到一个，跳到下一个桶
            }
        }
    }
}

/**
 * 计算文件哈希 (支持 API 读取与物理回退读取)
 * @param file_path 文件路径 (用于 API 读取)
 * @param state XXHash 状态机
 * @param buffer 共享缓冲区
 * @param bufferSize 缓冲区大小
 * @param attr_list (新增) 文件的属性列表，用于物理读取回退
 * @return 哈希值
 */
uint64_t NTFSAnalyzer::CalculateFileHashFast(
    const std::wstring& file_path,
    XXH64_state_t* state,
    char* buffer,
    size_t bufferSize,
    const std::vector<AttributeRunInfo>& attr_list)
{
    // --- 尝试方法 A: 标准 API 读取 ---
    HANDLE hFile = CreateFileW(file_path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, NULL);

    // 如果 API 打开成功，走标准流程
    if (hFile != INVALID_HANDLE_VALUE) {
        XXH64_reset(state, 0);
        DWORD bytesRead = 0;
        bool success = true;
        while (ReadFile(hFile, buffer, (DWORD)bufferSize, &bytesRead, NULL) && bytesRead > 0) {
            if (XXH64_update(state, buffer, bytesRead) == XXH_ERROR) {
                success = false; break;
            }
        }
        CloseHandle(hFile);
        return success ? XXH64_digest(state) : 0;
    }

    // --- 尝试方法 B: 物理卷直读 (针对被锁定的系统文件) ---
    // 如果没有属性列表，或者打开失败且无法回退，则返回 0
    if (attr_list.empty()) return 0;

    // 1. 寻找未命名的 $DATA 属性 (主文件流)
    const AttributeRunInfo* data_attr = nullptr;
    for (const auto& attr : attr_list) {
        // Type 128 = 0x80 = $DATA, 且没有流名称 (Stream Name Empty) 才是主内容
        if (attr.type == 0x80 && attr.stream_name.empty()) {
            data_attr = &attr;
            break;
        }
    }

    // 如果没找到主数据流，无法计算
    if (!data_attr) return 0;

    // 2. 准备物理读取
    // 注意：NTFS 压缩文件的物理数据是压缩的，Hash 与 API 读取不一致。
    // 如果需要严格一致，这里需要判断 attr.flags 是否包含压缩/加密，并跳过或自行解压。

    uint64_t logical_size = data_attr->rl.data_size; // 文件的真实逻辑大小
    uint64_t bytes_processed_total = 0;
    uint64_t cluster_size = this->bytes_per_cluster; // 确保类中有这个成员

    XXH64_reset(state, 0);

    // std::cout << " [Fallback] 正在物理读取核心文件: " << std::string(file_path.begin(), file_path.end()) << std::endl;

    for (const auto& run : data_attr->rl.runs) {
        if (bytes_processed_total >= logical_size) break;

        uint64_t run_bytes_total = run.length * cluster_size;

        // --- 关键：计算当前 Run 需要读取的有效字节数 ---
        // 不能读多了，否则会把簇尾部的垃圾数据 (Slack Space) 算进 Hash
        uint64_t bytes_remaining_file = logical_size - bytes_processed_total;
        uint64_t bytes_to_consume_this_run = min(run_bytes_total, bytes_remaining_file);

        uint64_t run_offset_in_run = 0; // 当前 Run 内部已处理的偏移

        while (run_offset_in_run < bytes_to_consume_this_run) {
            // 本次循环读取的大小
            DWORD chunk = (DWORD)min((uint64_t)bufferSize, bytes_to_consume_this_run - run_offset_in_run);

            if (run.is_sparse) {
                // --- 情况 1: 稀疏簇 (Sparse) ---
                // 逻辑上是 0，物理上不占用空间
                memset(buffer, 0, chunk);
                XXH64_update(state, buffer, chunk);
            }
            else {
                // --- 情况 2: 物理簇 ---
                uint64_t read_offset = (run.abs_lcn * cluster_size) + run_offset_in_run;

                LARGE_INTEGER li;
                li.QuadPart = read_offset;

                // 使用卷句柄读取
                // 注意：如果是在多线程环境，SetFilePointerEx + ReadFile 需要加锁，或使用 Overlapped 结构
                if (!SetFilePointerEx(this->hVolume, li, NULL, FILE_BEGIN)) return 0;

                DWORD read = 0;
                if (!ReadFile(this->hVolume, buffer, chunk, &read, NULL) || read != chunk) {
                    // 读取失败 (可能是坏道或越界)
                    return 0;
                }

                XXH64_update(state, buffer, read);
            }

            run_offset_in_run += chunk;
        }

        bytes_processed_total += bytes_to_consume_this_run;
    }

    // 只有当处理的数据量等于逻辑大小时，Hash 才有效
    if (bytes_processed_total == logical_size) {
        return XXH64_digest(state);
    }

    return 0;
}

void NTFSAnalyzer::ExportSnapshot(const std::string& filepath) {
    GetMftRecordCount();

    std::ofstream outFile(filepath);
    if (!outFile.is_open()) {
        std::cerr << "[-] 无法创建文件: " << filepath << std::endl;
        return;
    }

    // 写入CSV头
    outFile << "Index,LCN,Hash,Path\n";

    XXH64_state_t* state = XXH64_createState();
    const size_t kBufferSize = 1024 * 1024;
    std::unique_ptr<char[]> shared_buffer(new(std::nothrow) char[kBufferSize]);

    std::cout << "[*] 正在导出哈希快照至 " << filepath << " (总记录数: " << this->mft_record_count << ") ..." << std::endl;

    uint32_t tracked_files = 0;
    for (uint32_t i = 0; i < this->mft_record_count; i++) {
        // 进度反馈，方便你在控制台看到它确实在跑
        if (i % 5000 == 0) {
            std::cout << "    进度: " << (i * 100 / this->mft_record_count) << "%" << "\r" << std::flush;
        }

        std::vector<uint8_t> record_data;
        if (!GetMftRecord(i, record_data)) continue;

        uint16_t flags = *((uint16_t*)(record_data.data() + 22));
        if (!(flags & 0x01)) continue; // 跳过未分配记录

        auto attr_list = ParseAllRunListsFromMFTRecord(record_data);
        bool has_non_resident = false;
        int64_t start_lcn = -1;

        for (const auto& attr : attr_list) {
            if (!attr.rl.runs.empty()) {
                has_non_resident = true;
                // 使用 abs_lcn 记录物理位置，方便后续分析
                start_lcn = attr.rl.runs[0].abs_lcn;
                break;
            }
        }

        // 保持你原来的逻辑：只找有 RunList 的文件
        if (!has_non_resident) continue;

        std::wstring full_path = GetFullPath(i);
        if (full_path.empty()) continue;

        uint64_t hash = CalculateFileHashFast(full_path, state, shared_buffer.get(), kBufferSize, attr_list);

        // 如果哈希为0，可能是系统锁定文件。
        // 为了“全量”对比，建议即使哈希为0也记录下来（存个标记），或者确信只对比能读到的文件
        if (hash != 0) {
            // 简单处理路径转换，确保 CSV 格式不出错
            outFile << i << ","
                << start_lcn << ","
                << std::hex << hash << std::dec << ","
                << "file" << "\n";
            tracked_files++;
        }
    }

    XXH64_freeState(state);
    outFile.close();
    std::cout << "\n[+] 快照导出完成。总计记录: " << tracked_files << " 个文件。" << std::endl;
}

bool NTFSAnalyzer::EnsureVDSReady() {
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;

    SC_HANDLE service = OpenService(scm, L"vds", SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP);
    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS_PROCESS status;
    DWORD bytesNeeded;
    QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&status, sizeof(status), &bytesNeeded);

    // 1. 如果服务根本没跑，直接启动
    if (status.dwCurrentState != SERVICE_RUNNING) {
        std::cout << "[!] VDS 未运行，正在启动..." << std::endl;
        StartService(service, 0, NULL);
        Sleep(2000);
    }
    // 2. 如果服务在跑，做一个简单的“功能性检查”
    else {
        // 探测 diskpart 是否能响应，给 3 秒超时
        int probe = system("echo exit | diskpart > nul 2>&1");
        if (probe != 0) {
            std::cout << "[!] VDS 响应异常(僵死)，正在强制重启服务..." << std::endl;
            SERVICE_STATUS s;
            ControlService(service, SERVICE_CONTROL_STOP, &s);
            Sleep(2000);
            StartService(service, 0, NULL);
            Sleep(2000);
        }
    }

    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return true;
}

bool NTFSAnalyzer::ExecutePhysicalPartitionMove(int drive_index, DWORD partition_number, const std::string& direction, double size_gb) {
    std::cout << "\n========== 启动分区平移 (成员函数模式) ==========" << std::endl;

    // 1. 直接使用类成员变量 original_partition_start_offset
    // 确保在此之前调用过 SaveOriginalPartitionBounds
    if (this->original_partition_start_offset == 0 && this->original_partition_length == 0) {
        std::cerr << "[-] 错误: 分区信息未初始化。请先调用 SaveOriginalPartitionBounds。" << std::endl;
        return false;
    }

    // 2. 计算位移量
    uint64_t offset_bytes = static_cast<uint64_t>(size_gb * 1024 * 1024 * 1024);
    uint64_t target_start = 0;

    // 3. 计算目标位置
    if (direction == "left") {
        if (offset_bytes >= this->original_partition_start_offset) {
            std::cerr << "[-] 错误：左移距离超过了磁盘起点。" << std::endl;
            return false;
        }
        target_start = this->original_partition_start_offset - offset_bytes;
        std::cout << "[+] 计划向左移动: " << size_gb << " GB" << std::endl;
    }
    else if (direction == "right") {
        target_start = this->original_partition_start_offset + offset_bytes;
        std::cout << "[+] 计划向右移动: " << size_gb << " GB" << std::endl;
    }
    else {
        std::cerr << "[-] 错误：未知方向 " << direction << std::endl;
        return false;
    }

    std::cout << " -> 起点变化: " << this->original_partition_start_offset << " => " << target_start << std::endl;

    // 4. 锁定卷并执行搬运
    // 使用类内已有的 PrepareVolumeForPhysicalMove
    if (!LockAndDismountVolume(this->volume_guid_path)) {
        std::cerr << "[-] 无法锁定卷，移动中止。" << std::endl;
        return false;
    }

    // 5. 调用核心物理搬运函数
    return ExecutePhysicalPartitionMove(drive_index, partition_number, target_start);
}


void NTFSAnalyzer::LeftShrink(uint64_t disk, uint64_t volume, double sz) {
    do {
        if (!InitializeTargetPoint(sz))
            break;
        BuildFileIndexCache();
        // 步骤 2: 分区内部搬迁
        if (!RelocateDataInside())
            break;
        ForceUpdateDiskProperties(disk);
        // 步骤 3: 修改逻辑长度 (diskpart)
        if (!ExecuteLogicalResize(boundary_lcn))
            break;
        // 步骤 4: 锁定并卸载，准备物理移动
        if (!LockAndDismountVolume(volume_guid_path))
            break;
        // 步骤 5: 计算贴合右侧的新起点
        uint64_t finalMoveTarget = CalculateRightAlignedStart(disk, volume);
        // 步骤 6: 执行物理搬迁
        ExecutePhysicalPartitionMove(disk, volume, finalMoveTarget);
        // 最后扩展C盘
        // ExecuteLogicalExtendC();
    } while (false);
}

void NTFSAnalyzer::Restore(int disk_index, DWORD partition_number, uint64_t offset, uint64_t length) {
    std::cout << "\n========== 启动还原流程 (无状态模式) ==========" << std::endl;

    SetPartition(offset, length);

    if (!LockAndDismountVolume(volume_guid_path)) return;

    std::cout << "[Step 1] 执行物理回迁 (目标偏移: " << offset << ")..." << std::endl;
    // 注意：这里需要物理磁盘权限，确保以管理员运行
    if (!ExecutePhysicalPartitionMove(disk_index, partition_number, offset)) {
        std::cerr << "[-] 物理回迁失败。" << std::endl;
        return;
    }

    ForceUpdateDiskProperties(disk_index);

    // 第二步：逻辑扩展 (将分区表中的长度改回原始大小)
    // 计算目标总簇数：总字节长度 / 每个簇的字节数
    uint64_t target_total_clusters = length / this->bytes_per_cluster;

    std::cout << "[Step 2] 执行逻辑扩展 (目标长度: " << length
        << " 字节, 约 " << target_total_clusters << " 簇)..." << std::endl;

    // 使用合并后的 Resize 函数执行精确扩展
    if (!ExecuteLogicalResize(target_total_clusters)) {
        std::cerr << "[-] 逻辑扩展失败。" << std::endl;
        return;
    }
}


/**
 * 综合操作：调整大小并移动分区
 * @param disk: 磁盘号
 * @param part: 分区号
 * @param target_size_gb: 调整后的目标大小 (GB)
 * @param direction: 移动方向 ("left" 或 "right")
 * @param move_offset_gb: 移动距离 (GB)，0 表示原地不动
 */
bool NTFSAnalyzer::ExecuteResizeAndMove(int disk, int part, double target_size_gb,
    std::string direction, double move_offset_gb)
{
    std::cout << "\n========== 启动复合操作: 调整大小与移动 ==========" << std::endl;

    // 1. 初始化计算：确定目标簇数边界 (boundary_lcn)
    // 这一步会判断是缩容还是扩容，并设置 boundary_lcn
    if (!InitializeTargetPoint(target_size_gb)) {
        std::cerr << "[-] 目标大小计算失败。" << std::endl;
        return false;
    }

    bool is_shrink = (this->boundary_lcn < this->total_clusters);
    bool is_extend = (this->boundary_lcn > this->total_clusters);
    bool is_move = (move_offset_gb > 0.001); // 允许微小误差

    // 2. 场景判断与流程编排
    // ---------------------------------------------------------

    // 场景 A: 仅原地调整大小 (无移动)
    if (!is_move) {
        if (is_shrink) {
            // 原地缩容标准流程
            BuildFileIndexCache();
            if (!RelocateDataInside()) return false; // 搬迁数据
            return ExecuteLogicalResize(this->boundary_lcn); // 切割边界
        }
        else if (is_extend) {
            // 原地扩容标准流程
            return ExecuteLogicalResize(this->boundary_lcn); // 扩展边界
        }
        else {
            std::cout << "[!] 大小未变且无移动，任务结束。" << std::endl;
            return true;
        }
    }

    // 场景 B: 复合操作 (含移动)
    // ---------------------------------------------------------

    // 计算物理移动的目标位置 (字节)
    uint64_t move_bytes = (uint64_t)(move_offset_gb * 1024 * 1024 * 1024);
    uint64_t target_start_offset = 0;

    if (direction == "left") {
        if (move_bytes > this->original_partition_start_offset) {
            std::cerr << "[-] 错误：左移距离超出磁盘起点！" << std::endl;
            return false;
        }
        target_start_offset = this->original_partition_start_offset - move_bytes;
    }
    else if (direction == "right") {
        target_start_offset = this->original_partition_start_offset + move_bytes;
    }
    else {
        std::cerr << "[-] 错误：未知方向 " << direction << std::endl;
        return false;
    }

    // --- 核心执行流 ---

    if (is_shrink) {
        std::cout << "[Step 1/3] 执行缩容前的数据撤离..." << std::endl;
        // 1. 先在逻辑上把数据搬空
        BuildFileIndexCache();
        if (!RelocateDataInside()) return false;

        std::cout << "[Step 2/3] 执行逻辑缩容 (切断尾部)..." << std::endl;
        // 2. 缩小逻辑分区，腾出空间 (无论向左向右移，先变小总是安全的)
        if (!ExecuteLogicalResize(this->boundary_lcn)) return false;

        std::cout << "[Step 3/3] 执行物理平移..." << std::endl;
        // 3. 锁定卷准备物理移动
        if (!LockAndDismountVolume(this->volume_guid_path)) return false;

        // 4. 物理搬运到新起点
        return ExecutePhysicalPartitionMove(disk, part, target_start_offset);
    }
    else { // 扩容 (is_extend) 或 大小不变但移动
        std::cout << "[Step 1/2] 执行物理平移..." << std::endl;

        // 1. 先移动
        if (!LockAndDismountVolume(this->volume_guid_path)) return false;

        if (!ExecutePhysicalPartitionMove(disk, part, target_start_offset)) return false;

        // 2. 移动完成后，需要在新位置执行逻辑扩容
        // 此时系统可能需要重新识别卷，建议在 Resize 里已有的 Rescan/Sleep 发挥作用
        if (is_extend) {
            std::cout << "[Step 2/2] 执行逻辑扩容..." << std::endl;
            // ExecuteLogicalResize 会比较 boundary_lcn 和 current_total
            return ExecuteLogicalResize(this->boundary_lcn);
        }
        return true;
    }
}


std::wstring NTFSAnalyzer::GetVolumePathFromDiskPartition(DWORD diskTarget, DWORD partTarget) {
    wchar_t volumeName[MAX_PATH];
    HANDLE hFind = FindFirstVolumeW(volumeName, ARRAYSIZE(volumeName));
    if (hFind == INVALID_HANDLE_VALUE) return L"";

    do {
        // 去掉末尾的反斜杠以打开卷句柄 (例如 "\\?\Volume{...}\" -> "\\?\Volume{...}")
        std::wstring volStr = volumeName;
        if (!volStr.empty() && volStr.back() == L'\\') volStr.pop_back();

        HANDLE hVol = CreateFileW(volStr.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING, 0, NULL);

        if (hVol != INVALID_HANDLE_VALUE) {
            STORAGE_DEVICE_NUMBER sdn;
            DWORD bytes;
            if (DeviceIoControl(hVol, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn, sizeof(sdn), &bytes, NULL)) {
                // 注意：NTFS分区通常在 Disk Number 和 Partition Number 上匹配
                // 注意 PartitionNumber 在 GPT 下是从 1 开始的索引
                if (sdn.DeviceType == FILE_DEVICE_DISK && sdn.DeviceNumber == diskTarget && sdn.PartitionNumber == partTarget) {
                    CloseHandle(hVol);
                    FindVolumeClose(hFind);
                    return volStr; // 返回 \\?\Volume{guid}
                }
            }
            CloseHandle(hVol);
        }
    } while (FindNextVolumeW(hFind, volumeName, ARRAYSIZE(volumeName)));

    FindVolumeClose(hFind);
    return L"";
}


std::wstring NTFSAnalyzer::GetMountPoint(const std::wstring& volumeGuidPath) {
    // 第一步：确保 GUID 路径以反斜杠结尾，这是 API 的强制要求
    std::wstring strictVolumeName = volumeGuidPath;
    if (strictVolumeName.back() != L'\\') {
        strictVolumeName += L'\\';
    }

    // 第二步：准备缓冲区
    // 这个 API 返回的是一组以 \0 分隔的字符串，以双 \0 结束
    wchar_t buffer[MAX_PATH * 2];
    DWORD returnLength = 0;

    if (GetVolumePathNamesForVolumeNameW(strictVolumeName.c_str(), buffer, ARRAYSIZE(buffer), &returnLength)) {
        // 如果该卷有挂载点，buffer 的第一个字符串就是盘符（如 "D:\"）
        if (buffer[0] != L'\0') {
            return std::wstring(buffer);
        }
    }
    else {
        DWORD err = GetLastError();
        std::cerr << "获取盘符失败，错误码: " << err << std::endl;
    }

    // 如果没有盘符（例如隐藏分区），返回 GUID 路径本身（带斜杠）
    return strictVolumeName;
}


bool NTFSAnalyzer::ReadDiskInfo(int driveIndex) {
    disk_info = DiskInfo();
    disk_info.disk_id = driveIndex;

    std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(driveIndex);
    HANDLE hDisk = CreateFileW(path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);

    if (hDisk == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] 无法打开物理驱动器，请确保以管理员权限运行。错误代码: " << GetLastError() << std::endl;
        return false;
    }

    DISK_GEOMETRY geometry = {};
    DWORD bytesReturned = 0;
    if (DeviceIoControl(hDisk, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geometry, sizeof(geometry), &bytesReturned, NULL)) {
        disk_info.bytes_per_sector = geometry.BytesPerSector;
        disk_info.cylinders = (uint64_t)geometry.Cylinders.QuadPart;
        disk_info.heads = geometry.TracksPerCylinder;
        disk_info.sectors_per_track = geometry.SectorsPerTrack;
    }

    GET_LENGTH_INFORMATION lengthInfo = {};
    if (DeviceIoControl(hDisk, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &lengthInfo, sizeof(lengthInfo), &bytesReturned, NULL)) {
        disk_info.size_bytes = (uint64_t)lengthInfo.Length.QuadPart;
    }

    if (disk_info.bytes_per_sector > 0 && disk_info.size_bytes > 0) {
        disk_info.physical_sectors = disk_info.size_bytes / disk_info.bytes_per_sector;
    }

    STORAGE_PROPERTY_QUERY query = {};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    BYTE descBuffer[1024] = {};
    if (DeviceIoControl(hDisk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), descBuffer, sizeof(descBuffer), &bytesReturned, NULL)) {
        STORAGE_DEVICE_DESCRIPTOR* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(descBuffer);
        auto getStr = [&](DWORD offset) -> std::string {
            if (offset == 0 || offset >= sizeof(descBuffer)) return "";
            const char* s = reinterpret_cast<const char*>(descBuffer + offset);
            return std::string(s);
        };

        std::string vendor = getStr(desc->VendorIdOffset);
        std::string product = getStr(desc->ProductIdOffset);
        std::string serial = getStr(desc->SerialNumberOffset);

        if (!vendor.empty() || !product.empty()) {
            if (!vendor.empty() && !product.empty()) disk_info.model = vendor + " " + product;
            else disk_info.model = vendor + product;
        }

        if (!serial.empty()) disk_info.serial = serial;

        if (desc->BusType == BusTypeVirtual) {
            disk_info.media_type = "Virtual";
        }
    }
                                                                                                                      
    if (disk_info.media_type.empty()) {
        query.PropertyId = StorageDeviceSeekPenaltyProperty;
        DEVICE_SEEK_PENALTY_DESCRIPTOR seekPenalty = {};
        if (DeviceIoControl(hDisk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &seekPenalty, sizeof(seekPenalty), &bytesReturned, NULL)) {
            disk_info.media_type = seekPenalty.IncursSeekPenalty ? "HDD" : "SSD";
        }
    }

    if (disk_info.media_type.empty()) {
        disk_info.media_type = "Unknown";
    }

    const DWORD layoutBufferSize = 16384;
    std::vector<BYTE> layoutBuffer(layoutBufferSize);
    if (DeviceIoControl(hDisk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, layoutBuffer.data(), layoutBufferSize, &bytesReturned, NULL)) {
        DRIVE_LAYOUT_INFORMATION_EX* layout = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(layoutBuffer.data());
        if (layout->PartitionStyle == PARTITION_STYLE_GPT) {
            disk_info.partition_style = "GPT";
            disk_info.disk_guid = GuidToString(layout->Gpt.DiskId);
        }
        else if (layout->PartitionStyle == PARTITION_STYLE_MBR) {
            disk_info.partition_style = "MBR";
        }
        else {
            disk_info.partition_style = "RAW";
        }
    }

    CloseHandle(hDisk);
    return true;
}

bool NTFSAnalyzer::ReadPartitionInfos(int driveIndex) {
    partition_infos.clear();

    if (!ReadDiskInfo(driveIndex)) {
        return false;
    }

    std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(driveIndex);
    HANDLE hDisk = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_EXISTING, 0, NULL);

    if (hDisk == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] 无法打开物理驱动器，请确保以管理员权限运行。错误代码: "
            << GetLastError() << std::endl;
        return false;
    }

    const DWORD bufferSize = 16384;
    std::vector<BYTE> buffer(bufferSize);
    DWORD bytesReturned = 0;

    BOOL result =
        DeviceIoControl(hDisk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0,
            buffer.data(), bufferSize, &bytesReturned, NULL);

    if (!result) {
        std::cerr << "[-] 获取磁盘布局失败。错误代码: " << GetLastError()
            << std::endl;
        CloseHandle(hDisk);
        return false;
    }

    DRIVE_LAYOUT_INFORMATION_EX* layout =
        reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(buffer.data());

    for (DWORD i = 0; i < layout->PartitionCount; ++i) {
        PARTITION_INFORMATION_EX& part = layout->PartitionEntry[i];
        if (part.PartitionNumber == 0) continue;

        PartitionInfo info;
        info.disk_id = driveIndex;
        info.part_number = part.PartitionNumber;
        info.start_offset = (uint64_t)part.StartingOffset.QuadPart;
        info.length = (uint64_t)part.PartitionLength.QuadPart;

        if (layout->PartitionStyle == PARTITION_STYLE_GPT) {
            info.partition_type_guid = GuidToString(part.Gpt.PartitionType);
            info.partition_id_guid = GuidToString(part.Gpt.PartitionId);
            info.partition_type_label = PartitionTypeToLabel(part.Gpt.PartitionType);
        }

        if (disk_info.bytes_per_sector > 0) {
            info.first_sector = info.start_offset / disk_info.bytes_per_sector;
            if (info.length > 0) {
                info.last_sector =
                    (info.start_offset + info.length - 1) / disk_info.bytes_per_sector;
            }
            info.total_sectors = info.length / disk_info.bytes_per_sector;
        }

        info.volume_guid_path = GetVolumePathFromDiskPartition(
            (DWORD)driveIndex, (DWORD)part.PartitionNumber);
        info.mount_point = info.volume_guid_path.empty() ? L"" : GetMountPoint(info.volume_guid_path);

        if (!info.volume_guid_path.empty()) {
            std::wstring volPath = EnsureTrailingBackslash(info.volume_guid_path);

            wchar_t fsName[MAX_PATH] = { 0 };
            DWORD serial = 0;
            if (GetVolumeInformationW(volPath.c_str(), NULL, 0, &serial, NULL, NULL,
                fsName, ARRAYSIZE(fsName))) {
                info.volume_serial = serial;
                info.file_system = WStringToString(fsName);
            }

            ULARGE_INTEGER freeBytes = { 0 };
            ULARGE_INTEGER totalBytes = { 0 };
            ULARGE_INTEGER totalFree = { 0 };
            if (GetDiskFreeSpaceExW(volPath.c_str(), &freeBytes, &totalBytes,
                &totalFree)) {
                info.usage.total_bytes = (uint64_t)totalBytes.QuadPart;
                info.usage.free_bytes = (uint64_t)totalFree.QuadPart;
                info.usage.used_bytes = info.usage.total_bytes - info.usage.free_bytes;
            }

            if (info.file_system == "NTFS") {
                // 仅对当前已打开/解析的目标卷填充 NTFS 细节
                if (!volume_guid_path.empty() && !info.volume_guid_path.empty() &&
                    _wcsicmp(info.volume_guid_path.c_str(), volume_guid_path.c_str()) == 0) {
                    info.sectors_per_cluster = boot_sector.sectors_per_cluster;

                    uint32_t bytes_per_sector = boot_sector.bytes_per_sector;
                    uint32_t bytes_per_cluster =
                        bytes_per_sector * boot_sector.sectors_per_cluster;

                    int8_t clusters_per_mft = boot_sector.clusters_per_mft_record;
                    uint32_t mft_record_size = 0;
                    if (clusters_per_mft > 0) {
                        mft_record_size = clusters_per_mft * bytes_per_cluster;
                    }
                    else {
                        mft_record_size = 1u << (-clusters_per_mft);
                    }
                    if (bytes_per_sector > 0) {
                        info.sectors_per_record = mft_record_size / bytes_per_sector;
                    }

                    int8_t clusters_per_index = boot_sector.clusters_per_index_record;
                    uint32_t index_record_size = 0;
                    if (clusters_per_index > 0) {
                        index_record_size = clusters_per_index * bytes_per_cluster;
                    }
                    else {
                        index_record_size = 1u << (-clusters_per_index);
                    }

                    info.mft_lcn = boot_sector.mft_start_cluster;
                    info.mftmirr_lcn = boot_sector.mftmirr_start_cluster;
                }
            }
        }

        partition_infos.push_back(info);
    }

    CloseHandle(hDisk);
    return true;
}

void NTFSAnalyzer::PrintPartitionInfo(int driveIndex, int partNumber) {
    if (!ReadPartitionInfos(driveIndex)) {
        return;
    }

    PartitionInfo* target = nullptr;
    for (auto& info : partition_infos) {
        if ((int)info.part_number == partNumber) {
            target = &info;
            break;
        }
    }

    if (!target) {
        std::cerr << "[-] 未找到分区信息: Disk " << driveIndex << " Part " << partNumber << std::endl;
        return;
    }

    // 如果是 NTFS 但未填充细节，尝试只读打开目标卷获取引导扇区信息
    if (target->file_system == "NTFS" && target->sectors_per_cluster == 0 && !target->volume_guid_path.empty()) {
        std::wstring volPath = EnsureTrailingBackslash(target->volume_guid_path);
        if (OpenVolumeReadOnly(volPath.c_str()) && ReadNtfsVolumeData()) {
            target->sectors_per_cluster = boot_sector.sectors_per_cluster;

            uint32_t bytes_per_sector = boot_sector.bytes_per_sector ? boot_sector.bytes_per_sector : this->bytes_per_sector;
            uint32_t bytes_per_cluster = bytes_per_sector * boot_sector.sectors_per_cluster;

            int8_t clusters_per_mft = boot_sector.clusters_per_mft_record;
            uint32_t mft_record_size_local = 0;
            if (clusters_per_mft > 0) {
                mft_record_size_local = clusters_per_mft * bytes_per_cluster;
            }
            else if (clusters_per_mft < 0) {
                mft_record_size_local = 1u << (-clusters_per_mft);
            }
            else if (mft_record_size > 0) {
                mft_record_size_local = (uint32_t)mft_record_size;
            }
            if (bytes_per_sector > 0 && mft_record_size_local > 0) {
                target->sectors_per_record = mft_record_size_local / bytes_per_sector;
            }

            int8_t clusters_per_index = boot_sector.clusters_per_index_record;
            uint32_t index_record_size_local = 0;
            if (clusters_per_index > 0) {
                index_record_size_local = clusters_per_index * bytes_per_cluster;
            }
            else if (clusters_per_index < 0) {
                index_record_size_local = 1u << (-clusters_per_index);
            }
            target->mft_lcn = boot_sector.mft_start_cluster;
            target->mftmirr_lcn = boot_sector.mftmirr_start_cluster;
        }

        if (hVolume != INVALID_HANDLE_VALUE) {
            CloseHandle(hVolume);
            hVolume = INVALID_HANDLE_VALUE;
        }
    }

    std::cout << "\n================ 分区信息 ================" << std::endl;
    std::cout << "Disk: " << driveIndex << "  Partition: " << partNumber << std::endl;
    std::cout << "Type GUID: " << (target->partition_type_guid.empty() ? "Unknown" : target->partition_type_guid) << std::endl;
    std::cout << "Type Label: " << (target->partition_type_label.empty() ? "Unknown" : target->partition_type_label) << std::endl;
    std::cout << "Partition ID: " << (target->partition_id_guid.empty() ? "Unknown" : target->partition_id_guid) << std::endl;
    std::cout << "File System: " << (target->file_system.empty() ? "Unknown" : target->file_system) << std::endl;
    if (target->volume_serial != 0) {
        std::cout << "Serial Number: 0x" << std::hex << target->volume_serial << std::dec << std::endl;
    }
    std::cout << "Start Offset: " << target->start_offset << std::endl;
    std::cout << "Length: " << target->length << std::endl;
    std::cout << "First Sector: " << target->first_sector << std::endl;
    std::cout << "Last Sector: " << target->last_sector << std::endl;
    std::cout << "Total Sectors: " << target->total_sectors << std::endl;
    std::cout << "Mount Point: " << WStringToString(target->mount_point) << std::endl;
    std::cout << "Volume GUID: " << WStringToString(target->volume_guid_path) << std::endl;

    if (target->usage.total_bytes > 0) {
        double total_gb = (double)target->usage.total_bytes / (1024 * 1024 * 1024);
        double used_gb = (double)target->usage.used_bytes / (1024 * 1024 * 1024);
        double free_gb = (double)target->usage.free_bytes / (1024 * 1024 * 1024);
        std::cout << "Total: " << std::fixed << std::setprecision(2) << total_gb << " GB" << std::endl;
        std::cout << "Used: " << std::fixed << std::setprecision(2) << used_gb << " GB" << std::endl;
        std::cout << "Free: " << std::fixed << std::setprecision(2) << free_gb << " GB" << std::endl;
    }

    if (target->file_system == "NTFS" && target->sectors_per_cluster > 0) {
        std::cout << "Sectors per Cluster: " << target->sectors_per_cluster
                  << " (" << (target->sectors_per_cluster * (boot_sector.bytes_per_sector ? boot_sector.bytes_per_sector : 512)) << " bytes)" << std::endl;
        std::cout << "Sectors per Record: " << target->sectors_per_record
                  << " (" << (target->sectors_per_record * (boot_sector.bytes_per_sector ? boot_sector.bytes_per_sector : 512)) << " bytes)" << std::endl;
        std::cout << "$MFT LCN: " << target->mft_lcn << std::endl;
        std::cout << "$MFTMirr LCN: " << target->mftmirr_lcn << std::endl;
    }

    std::cout << "==========================================" << std::endl;
}

void NTFSAnalyzer::PrintDriveLayout(int driveIndex) {
  if (!ReadDiskInfo(driveIndex)) {
    return;
  }

  std::cout << "\n================ 磁盘 " << driveIndex
            << " 属性信息 ================" << std::endl;
  std::cout << "设备名称: "
            << (disk_info.model.empty() ? "Unknown" : disk_info.model)
            << std::endl;
  std::cout << "介质类型: "
            << (disk_info.media_type.empty() ? "Unknown" : disk_info.media_type)
            << std::endl;
  std::cout << "分区风格: "
            << (disk_info.partition_style.empty() ? "Unknown"
                                                  : disk_info.partition_style)
            << std::endl;
  std::cout << "Cylinders: " << disk_info.cylinders << std::endl;
  std::cout << "Heads: " << disk_info.heads << std::endl;
  std::cout << "Sectors Per Track: " << disk_info.sectors_per_track
            << std::endl;
  std::cout << "Bytes Per Sector: " << disk_info.bytes_per_sector << std::endl;
  std::cout << "Physical Sectors: " << disk_info.physical_sectors << std::endl;
  if (!disk_info.disk_guid.empty()) {
    std::cout << "GPT GUID: " << disk_info.disk_guid << std::endl;
  }
  if (disk_info.size_bytes > 0) {
    double size_gb = (double)disk_info.size_bytes / (1024 * 1024 * 1024);
    std::cout << "Total Size: " << std::fixed << std::setprecision(2) << size_gb
              << " GB" << std::endl;
  }
  std::cout << "============================================================"
            << std::endl;
}


// 放在工具类或者 NTFSAnalyzer 的私有方法中
bool NTFSAnalyzer::ForceUpdateDiskProperties(int disk_index) {
    std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(disk_index);

    HANDLE hDisk = CreateFileW(path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);

    if (hDisk == INVALID_HANDLE_VALUE) {
        std::cerr << "[!] 无法打开物理磁盘句柄 (Err: " << GetLastError() << ")" << std::endl;
        return false;
    }

    DWORD dummy;
    // 核心指令：这会触发内核重新读取分区表和 BPB
    BOOL result = DeviceIoControl(hDisk, IOCTL_DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, &dummy, NULL);

    CloseHandle(hDisk);

    if (result) {
        std::cout << "[Kernel] 磁盘属性刷新指令已发送。" << std::endl;
    }
    else {
        std::cerr << "[Kernel] 磁盘属性刷新失败 (Err: " << GetLastError() << ")" << std::endl;
    }
    return result;
}
























