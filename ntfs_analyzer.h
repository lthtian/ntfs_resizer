#ifndef NTFS_ANALYZER_H
#define NTFS_ANALYZER_H

#include <windows.h>
#include <iostream>
#include <iomanip>
#include <vector>
#include <string>
#include <chrono>
#include <unordered_map>
#include <set>
#include <map>
#include <wincrypt.h>
#include <sstream>
#include "xxhash.h"
#include <fstream>

#pragma pack(push, 1)
// 引导扇区结构
struct BootSector {
    uint8_t  jump_code[3];
    char     oem_id[8];
    uint16_t bytes_per_sector;
    uint8_t  sectors_per_cluster;
    uint16_t reserved_sectors;
    uint8_t  unused1[5];
    uint8_t  media_descriptor;
    uint16_t unused2;
    uint16_t sectors_per_track;
    uint16_t number_of_heads;
    uint32_t hidden_sectors;
    uint32_t unused3;
    uint32_t unused4;
    uint64_t total_sectors;
    uint64_t mft_start_cluster;
    uint64_t mftmirr_start_cluster;
    int8_t   clusters_per_mft_record;
    uint8_t  unused5[3];
    int8_t   clusters_per_index_record;
    uint8_t  unused6[3];
    uint64_t volume_serial_number;
    uint32_t checksum;
    uint8_t  bootstrap[426];
    uint16_t signature;
};

// 属性头
struct AttributeHeader {
    uint32_t type;
    uint32_t length;
    uint8_t  non_resident;
    uint8_t  name_length;
    uint16_t name_offset;
    uint16_t flags;
    uint16_t attribute_id;
};

// 非常驻属性头
struct NonResidentAttribute {
    uint64_t start_vcn;
    uint64_t end_vcn;
    uint16_t run_array_offset;
    uint16_t compression_unit;
    uint32_t padding;
    uint64_t allocated_size;
    uint64_t data_size;
    uint64_t initialized_size;
    uint64_t compressed_size;
};
#pragma pack(pop)

// 数据运行信息
struct DataRun {
    int64_t abs_lcn;      // 绝对LCN偏移
    uint64_t length;     // 簇长度
    bool is_sparse;      // 是否为稀疏运行

    DataRun() : abs_lcn(0), length(0), is_sparse(false) {} // Inline
};

struct OldSpaceInfo {
    uint64_t lcn;
    uint64_t length;
};

struct RelocationResult {
    bool record_modified = false;
    uint64_t new_base_data_lcn = 0; // 通用：记录该记录 $DATA 属性的新起始 LCN
    std::vector<OldSpaceInfo> spaces_to_free;
};
// MFT记录信息结构
struct MFTRecordInfo {
    uint64_t record_id;
    std::string filename;
    bool is_directory;
    uint64_t parent_id;

    MFTRecordInfo() : record_id(0), is_directory(false), parent_id(0) {} // Inline
};

// 运行列表
struct RunList {
    std::vector<DataRun> runs;
    uint64_t start_vcn;
    uint64_t end_vcn;
    uint64_t allocated_size;
    uint64_t data_size;

    RunList() : start_vcn(0), end_vcn(0), allocated_size(0), data_size(0) {} // Inline

    void Print() const;
};

struct MftEntryInfo {
    std::wstring name;
    uint64_t parent_index;
    bool is_directory;
};

struct AttributeRunInfo {
    uint32_t type;
    uint16_t instance_id;
    std::wstring stream_name; // 宽字符流名
    RunList rl;
    uint32_t original_offset;
};

// AttrDef 每条记录的固定结构 (160 字节)
struct ATTR_DEF_ENTRY {
    wchar_t name[64];      // Unicode 名称 (以空字符结尾)
    uint32_t type_id;      // 偏移 0x80
    uint32_t display_rule; // 偏移 0x84
    uint64_t min_size;     // 偏移 0x88
    uint64_t max_size;     // 偏移 0x90
};

struct UsageInfo {
    uint64_t total_bytes = 0;
    uint64_t used_bytes = 0;
    uint64_t free_bytes = 0;
};

struct PartitionInfo {
    int disk_id = -1;
    uint32_t part_number = 0;

    uint64_t start_offset = 0;
    uint64_t length = 0;

    std::string partition_type_guid;
    std::string partition_id_guid;
    std::string partition_type_label; // EFI/MSR/Recovery/Data/Other

    std::wstring volume_guid_path;
    std::wstring mount_point;

    std::string file_system;
    uint32_t volume_serial = 0;

    uint64_t first_sector = 0;
    uint64_t last_sector = 0;
    uint64_t total_sectors = 0;

    UsageInfo usage;

    uint32_t sectors_per_cluster = 0;
    uint32_t sectors_per_record = 0;
    uint64_t mft_lcn = 0;
    uint64_t mftmirr_lcn = 0;
};

struct DiskInfo {
    int disk_id = -1;
    std::string model;
    std::string serial;
    std::string media_type; // SSD/HDD/Virtual/Unknown

    std::string partition_style; // GPT/MBR/RAW
    std::string disk_guid;        // GPT only

    uint64_t size_bytes = 0;
    uint64_t physical_sectors = 0;
    uint32_t bytes_per_sector = 0;

    uint64_t cylinders = 0;
    uint32_t heads = 0;
    uint32_t sectors_per_track = 0;
};

class NTFSAnalyzer {
public:
    HANDLE hVolume;

    // 引导扇区信息
    BootSector boot_sector;
    uint32_t bytes_per_sector;
    uint32_t bytes_per_cluster;
    uint64_t mft_start_cluster;
    uint64_t mft_start_offset;
    int32_t mft_record_size;
    uint64_t mft_record_count;
    uint64_t mftmirr_start_offset;
    uint64_t total_clusters;

    uint64_t boundary_lcn;

    std::vector<MFTRecordInfo> mft_records_info;
    std::vector<uint8_t> volume_bitmap;
    uint64_t bitmap_size_clusters;

    RunList mft_run_list;

    std::unordered_map<uint64_t, MftEntryInfo> mft_cache;

    uint64_t original_partition_start_offset;
    uint64_t original_partition_end_offset;    // 记录原分区物理结束位置
    uint64_t original_partition_length;

    std::map<uint32_t, std::wstring> attr_map;

    std::wstring current_mount_point;
    std::wstring volume_guid_path;

    DiskInfo disk_info;
    std::vector<PartitionInfo> partition_infos;

public:
    NTFSAnalyzer();
    ~NTFSAnalyzer();

    //--------初始化必须函数-------//

    // 申请卷句柄(读写), 会验证是否可以卸载和锁定
    bool OpenVolume(const wchar_t* volume_path);
    // 只读方式打开卷句柄(不卸载/不锁定)
    bool OpenVolumeReadOnly(const wchar_t* volume_path);

    // 解析引导扇区数据
    bool ReadBootSector();
    // 通过系统 API 读取 NTFS 关键信息(低权限)
    bool ReadNtfsVolumeData();

    // 解析记录0的RL, 用于修改RL
    bool InitRecord0RunList();

    // 解析簇位图
    bool ReadBitmap();

    // 设置特权
    bool EnablePrivilege(LPCWSTR privilege_name);
    void SetupEnvironment();

    // 解析目标分区具体信息 (offset / length / end)
    bool ReadPartition(int drive_index, DWORD partition_number);

    // 读取磁盘基础信息
    bool ReadDiskInfo(int drive_index);
    bool ReadPartitionInfos(int drive_index);
    void PrintPartitionInfo(int drive_index, int part_number);


    //--------核心基础操作-------//

    // 获取MFT记录 (依据index和记录0RL, 去底层读取对应的1024字节, 存入record_data)
    bool GetMftRecord(uint64_t record_number, std::vector<uint8_t>& record_data);

    // 获取当前分区MFT记录总数 (存在成员变量中)
    bool GetMftRecordCount();
    
    // buffer : 当前MFT记录对应的1024字节数据
    // 获取buffer中DATA属性的RL (非通用, 仅供只需要读取DATA属性的情况使用)
    RunList ParseRunListFromMftRecord(const std::vector<uint8_t>& record);

    // 获取buffer中所有属性的RL (通用, 额外解析了属性id和流名)
    std::vector<AttributeRunInfo> ParseAllRunListsFromMFTRecord(const std::vector<uint8_t>& record);

    // 获取buffer中的文件名
    std::string ParseFilenameFromMftRecord(const std::vector<uint8_t>& record);

    // 对簇位图进行范围修改 (物理底层 + 成员变量)
    bool UpdateBitmapOnDisk(uint64_t start_lcn, uint32_t count, bool set_used);

    // 对簇位图进行范围修改 (仅成员变量)
    void UpdateBitmapInMemory(uint64_t start_lcn, uint32_t count, bool set_used);

    // 从buffer中解析出所有Run
    std::vector<DataRun> ParseDataRuns(const uint8_t* run_ptr, const uint8_t* end_ptr);

    // 在位图中搜索连续的空闲簇(如果有设置缩容点可以选择受缩容点限制)
    uint64_t FindContinuousFreeClusters(uint32_t needed_count, uint64_t start_search_lcn = 16, bool use_shrink_limit = true);

    // 更新引导扇区字段 (MFT 或 MFTMirr 位置)
    bool UpdateBootSector(uint32_t offset, uint64_t new_value, bool sync_backup);

    // 通用物理 LCN 范围迁移函数 (支持重叠/双向拷贝)
    bool MigrateLcnRange(uint64_t source_lcn, uint64_t target_lcn, uint64_t cluster_count);

    // 将新RL转化为存储所需的字节流
    std::vector<uint8_t> EncodeRunList(const std::vector<DataRun>& new_runs);

    // 根据属性类型和id在buffer中找到其起始位移
    uint32_t FindAttributeOffset(const uint8_t* buffer, uint32_t type_code, uint16_t instance_id);

    // 利用将新的RL字节流应用到buffer中 (根据属性类型和id指定唯一RL)
    bool ApplyRunListUpdate(uint8_t* record_buf, uint32_t target_type, uint16_t instance_id, const std::vector<uint8_t>& new_run_list);

    // 将buffer写回物理底层
    bool WriteMftRecord(uint64_t record_index, const std::vector<uint8_t>& record_data, uint64_t new_mft_base_lcn = 0);


    //--------核心架构函数--------//

    // 传入预期大小, 构建缩容点/扩容点, 进行简易可行性分析
    bool InitializeTargetPoint(double target_size_gb);

    // 初始化属性名称 (从记录4中直接读取)
    bool ReadAttrDef();

    // 预扫描MFT记录, 构建路径回溯索引 (用于获取打开文件句柄的路径)
    void BuildFileIndexCache();

    // 封装整个内部搬迁流程(右向左)
    bool RelocateDataInside();

    // 对单个记录进行物理搬迁 (利用API实现, 针对普通文件)
    bool RelocateRecordWithApi(uint32_t record_index, int& cnt);

    // 对单个记录进行物理搬迁 (利用底层物理读写, 针对核心记录)
    bool RelocateRecordWithPhysical(uint32_t record_index);

    // 核心搬迁流程整合
    bool ProcessRecordDataRelocation(uint32_t record_index, std::vector<uint8_t>& record_data, RelocationResult& result);

    // 实现对于当前分区的逻辑缩容/扩容 (一般传入目标点就行)
    bool ExecuteLogicalResize(uint64_t target_boundary_lcn);

    // 将指定分区移动到目标点 (底层整体搬迁 + 分区表修改)
    bool ExecutePhysicalPartitionMove(int drive_index, DWORD partition_number, uint64_t target_start_byte);

    // 分区移动 (可以进一步输入移动方向和移动距离)
    bool ExecutePhysicalPartitionMove(int drive_index, DWORD partition_number, const std::string& direction, double size_gb);


    // 专门对于bitmap特化的搬迁函数
    bool RelocateBitmapSpecial(double target_percent = -1.0);

    // 最终做MFT镜像的同步, 目前比较简单, 后期还需要研究
    bool FinalizeMftMirrorSync();

    //--------流程整合函数--------//

    void LeftShrink(uint64_t disk, uint64_t volume, double sz);

    void Restore(int disk_index, DWORD partition_number, uint64_t offset, uint64_t length);

    bool ExecuteResizeAndMove(int disk, int part, double target_size_gb,
        std::string direction, double move_offset_gb);
    
    //--------各种辅助函数(重要)--------//

    // 判断当前记录是否是目录
    bool IsDirectoryMftRecord(const std::vector<uint8_t>& record);

    // 获取当前记录的父记录id
    uint64_t GetParentIDFromMftRecord(const std::vector<uint8_t>& record);

    // 设置脏位, 通知系统进行检查
    bool SetVolumeDirtyFlag(uint64_t mft_start_lcn);

    // 判断对应位是否被使用
    bool IsClusterUsed(uint64_t lcn);

    // 还原被 USA 替换的原始字节
    bool UnfixupMftRecord(std::vector<uint8_t>& record_data);
    void FixupMftRecord(std::vector<uint8_t>& record_data);

    // 获取目标MFT记录的真实路径
    std::wstring GetFullPath(uint64_t index);

    // 执行卷锁定和卸载, 在物理操作前使用
    bool LockAndDismountVolume(std::wstring& path);

    // 将记录0中的vcn映射到lcn
    uint64_t MftVcnToLcn(uint64_t vcn);

    // 对其到1MB (分区最好以MB对其, 读写效率更高)
    uint64_t AlignToMB(uint64_t offset);

    // 计算左缩后分区的起点
    uint64_t CalculateRightAlignedStart(int drive_index, DWORD partition_number);

    // 构造流路径 (用于指定获取目标流的文件句柄)
    std::wstring GetFileStreamPath(const std::wstring& base_w_path, const AttributeRunInfo& attr);

    // 通过对应MFT记录的文件路径获取index
    uint32_t GetFileRecordIndexByPath(const std::wstring& full_path);

    // 确保VDS服务正在运行 (貌似用处不大)
    bool EnsureVDSReady();

    // 获取指定分区的卷路径
    std::wstring GetVolumePathFromDiskPartition(DWORD diskTarget, DWORD partTarget);

    // 获取挂载点
    std::wstring GetMountPoint(const std::wstring& volumeGuidPath);

    // 刷新分区信息
    bool ForceUpdateDiskProperties(int disk_index);

    //--------各种辅助函数(可移除)--------//

    // 打印磁盘基础信息
    void PrintDriveLayout(int driveIndex);

    // 收集所有MFT记录的信息
    bool GetAllMFTRecordsInfo();

    // 打印指定MFT记录的详情
    void PrintMftRecordDiagnostics(uint64_t index);
 
    // 强制搬迁指定index对应记录到分区末尾 [测试用]
    bool MoveRecordForce(uint32_t record_index, double target_percent = -1);
    
    // 强制搬迁指定path对应记录到分区末尾 [测试用]
    bool MoveRecodeWithApi(const std::wstring& full_path, double target_percent = -1);

    // 人为设置分区的起点和长度
    void SetPartition(uint64_t start_offset, uint64_t total_length);

    // 检查簇位图一段区间的使用情况
    void CheckClusterBitmapStatus(uint64_t start_lcn, uint32_t count);

    // 扫描并打印所有超过目标节点的MFT记录
    void ScanAndPrintOutOfRangeRecords(double target_size_gb);

    // 随机生成一些有RL的核心文件与普通文件的ID
    void ListRelocationCandidates();

    // 计算单个文件哈希
    void ExportSnapshot(const std::string& output_filename);

    // 计算hash核心过程
    uint64_t CalculateFileHashFast(
        const std::wstring& file_path,
        XXH64_state_t* state,
        char* buffer,
        size_t bufferSize,
        const std::vector<AttributeRunInfo>& attr_list);

    // 实现对于当前分区的逻辑扩容
    bool ExecuteLogicalExtend();
};

#endif // NTFS_ANALYZER_H















