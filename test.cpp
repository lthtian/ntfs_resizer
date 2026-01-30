#include <windows.h>
#include <winioctl.h>
#include <iostream>
#include <vector>
#include <iomanip>
#include <initguid.h>

#include "ntfs_analyzer.h"



struct CommandArgs {
    int disk = -1;
    int part = -1;
    std::string action = "";
    double size = 0.0;
    uint64_t index = 0xFFFFFFFF; 
    std::wstring path = L"";
    double target_pct = 0.8;     
    uint64_t offset = 0;
    uint64_t length = 0;
    std::string direction = ""; // left 或 right
};

int main(int argc, char* argv[]) {
    CommandArgs args;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--disk" && i + 1 < argc) args.disk = std::stoi(argv[++i]);
        else if (arg == "--part" && i + 1 < argc) args.part = std::stoi(argv[++i]);
        else if (arg == "--action" && i + 1 < argc) args.action = argv[++i];
        else if (arg == "--size" && i + 1 < argc) args.size = std::stod(argv[++i]);
        else if (arg == "--index" && i + 1 < argc) args.index = std::stoull(argv[++i]);
        else if (arg == "--target_pct" && i + 1 < argc) args.target_pct = std::stod(argv[++i]);
        else if (arg == "--offset" && i + 1 < argc) args.offset = std::stoull(argv[++i]);
        else if (arg == "--length" && i + 1 < argc) args.length = std::stoull(argv[++i]);
        else if (arg == "--path" && i + 1 < argc) {
            std::string p = argv[++i];
            args.path = std::wstring(p.begin(), p.end());
        }
        else if (arg == "--direction" && i + 1 < argc) args.direction = argv[++i];
    }

    if (args.disk == -1 || args.part == -1 || args.action == "") {
        std::cerr << "[-] Error: Missing required arguments (--disk, --part, --action)." << std::endl;
        return 1;
    }

    NTFSAnalyzer analyzer;

    if (args.action == "print_disk") {
        analyzer.PrintDriveLayout(args.disk);
        return 0;
    }

    std::cout << "NTFS分区分析/移动工具" << std::endl;
    std::cout << "=============================" << std::endl;

    // 获取卷路径
    analyzer.volume_guid_path = analyzer.GetVolumePathFromDiskPartition((DWORD)args.disk, (DWORD)args.part);
    if (analyzer.volume_guid_path.empty()) {
        std::cerr << "找不到匹配的卷设备！" << std::endl;
        return 1;
    }

    // 记录分区参数
    analyzer.ReadPartition(args.disk, args.part);
    
    analyzer.current_mount_point = analyzer.GetMountPoint(analyzer.volume_guid_path);

    // 打开卷句柄
    if (!analyzer.OpenVolume(analyzer.volume_guid_path.c_str())) {
        std::cerr << "卷未锁定成功!" << std::endl;
        int x;
        std::cin >> x;
        return 1;
    }

    analyzer.SetupEnvironment();

    // 读取引导扇区
    if (!analyzer.ReadBootSector()) {
        std::cerr << "读取引导扇区失败" << std::endl;
        return 1;
    }

    // 解析属性名称
    if (!analyzer.ReadAttrDef()) {
        std::cerr << "解析AttrDef失败" << std::endl;
        return 1;
    }

    // 解析对应卷的簇位图
    if (!analyzer.ReadBitmap()) {
        std::cerr << "获取卷簇位图失败" << std::endl;
        return 1;
    }

    if (args.action == "shrink") {      // 左缩
        // 打印还原点数据，方便捕获
        std::cout << "ORIGIN_OFFSET:" << analyzer.original_partition_start_offset << std::endl;
        std::cout << "ORIGIN_LENGTH:" << analyzer.original_partition_length << std::endl;
        analyzer.LeftShrink(args.disk, args.part, args.size);
    }
    else if (args.action == "restore") {        // 还原
        analyzer.Restore(args.disk, args.part, args.offset, args.length);
    }
    else if (args.action == "force_move_mft") {     // 根据index移动对应文件
        analyzer.LockAndDismountVolume(analyzer.volume_guid_path);
        analyzer.MoveRecordForce(args.index, args.target_pct);
    }
    else if (args.action == "force_move_file") {    // 根据path移动对应文件
        analyzer.MoveRecodeWithApi(args.path, args.target_pct);
    }
    else if (args.action == "print_by_id") {        // 根据index打印对应文件细节
        analyzer.PrintMftRecordDiagnostics(args.index);
    }
    else if (args.action == "print_by_path") {      // 根据path打印对应文件细节
        uint32_t idx = analyzer.GetFileRecordIndexByPath(args.path);
        if (idx != 0xFFFFFFFF) {
            analyzer.PrintMftRecordDiagnostics(idx);
        }
    }
    else if (args.action == "check_bitmap") {       // 检索某区域簇位图的空闲情况
        analyzer.CheckClusterBitmapStatus(args.offset, args.length);
    }
    else if (args.action == "scan_out_of_range") {  // 打印所有超过某点的记录
        analyzer.ScanAndPrintOutOfRangeRecords(args.size);
    }
    else if (args.action == "list_candidates") {    // 随机打印一些有RL的核心记录和普通记录
        analyzer.ListRelocationCandidates();
    }
    else if (args.action == "dump_hash") {          // 获取分区所有文件hash并保存在文件中
        // 复用 --path 参数作为输出文件名，如果未提供则默认 output.csv
        std::string out_file = (args.path == L"") ? "output.csv" : std::string(args.path.begin(), args.path.end());
        analyzer.BuildFileIndexCache();
        analyzer.ExportSnapshot(out_file);
    }
    else if (args.action == "move_partition") {          // 对一个分区进行普通平移, 可以指定方向和距离
        if (args.size <= 0.0 || args.direction.empty()) {
            std::cerr << "[-] Error: move_partition 需要 --size 和 --direction" << std::endl;
        }
        else {
            // 直接调用成员函数
            if (analyzer.ExecutePhysicalPartitionMove(args.disk, args.part, args.direction, args.size)) {
                std::cout << "[SUCCESS] 分区平移作业顺利完成。" << std::endl;
            }
            else {
                std::cerr << "[-] 分区平移作业失败。" << std::endl;
            }
        }
    }
    else if (args.action == "resize_move") {
        // 参数映射说明：
        // --size       -> 调整后的目标最终大小 (GB)
        // --target_pct -> 移动距离 (GB) [利用这个double参数]
        // --direction  -> 移动方向 (left/right)
        double move_offset_gb = 0.0;
        if (args.target_pct > 0) {
            move_offset_gb = args.target_pct;
        }

        std::cout << "[Command] 复合操作: 目标大小=" << args.size << "GB";
        if (move_offset_gb > 0) {
            std::cout << ", 向" << (args.direction == "left" ? "左" : "右")
                << "移动 " << move_offset_gb << "GB";
        }
        else {
            std::cout << ", 原地调整";
        }
        std::cout << std::endl;

        // 2. 调用核心函数
        if (analyzer.ExecuteResizeAndMove(args.disk, args.part, args.size, args.direction, move_offset_gb)) {
            std::cout << "[SUCCESS] 复合调整作业成功完成！" << std::endl;
        }
    }

    std::cout << "程序退出。" << std::endl;

    return 0;
}
