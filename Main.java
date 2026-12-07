
import java.io.File;
import java.util.Scanner;

public class Main {

    static Scanner sc = new Scanner(System.in);

    static AuthService auth = new AuthService();
    static PcapAnalyzer analyzer = new PcapAnalyzer();

    public static void main(String[] args) {

        while (true) {

            System.out.println("\n================================");
            System.out.println("     NETWORK LOG ANALYZER");
            System.out.println("================================");

            System.out.println("1. Login");
            System.out.println("2. Register");
            System.out.println("3. Guest Login");
            System.out.println("4. Forgot Password");
            System.out.println("5. Exit");

            System.out.print("\nChoose an option: ");

            String choice = sc.nextLine();

            switch (choice) {

                case "1":
                    login();
                    break;

                case "2":
                    register();
                    break;

                case "3":
                    System.out.println("\nWelcome, Guest!");
                    dashboard();
                    break;

                case "4":
                    forgotPassword();
                    break;

                case "5":
                    System.out.println("Thank you for using the tool!");
                    return;

                default:
                    System.out.println("Invalid choice!");
            }
        }
    }

    // ================= LOGIN =================

    static void login() {

        System.out.print("Username: ");
        String username = sc.nextLine();

        System.out.print("Password: ");
        String password = sc.nextLine();

        if (auth.login(username, password)) {
            dashboard();
        }
    }

    // ================= REGISTRATION =================

    static void register() {

        System.out.println("\n===== REGISTRATION =====");

        System.out.print("Enter username: ");
        String username = sc.nextLine();

        System.out.print("Enter password: ");
        String password = sc.nextLine();

        System.out.print("Enter recovery answer: ");
        String answer = sc.nextLine();

        if (username.isBlank() || password.isBlank()
                || answer.isBlank()) {
            System.out.println("All fields are required.");
            return;
        }

        auth.register(username, password, answer);
    }

    // ================= FORGOT PASSWORD =================

    static void forgotPassword() {

        System.out.println("\n===== PASSWORD RECOVERY =====");

        System.out.print("Enter username: ");
        String username = sc.nextLine();

        System.out.print("Enter recovery answer: ");
        String answer = sc.nextLine();

        auth.forgotPassword(username, answer);
    }

    // ================= DASHBOARD =================

    static void dashboard() {

        while (true) {

            System.out.println("\n================================");
            System.out.println("          DASHBOARD");
            System.out.println("================================");

            System.out.println("1. Scan PCAP File");
            System.out.println("2. View Supported Features");
            System.out.println("3. Logout");

            System.out.print("\nChoose an option: ");

            String choice = sc.nextLine();

            switch (choice) {

                case "1":
                    selectPcapFile();
                    break;

                case "2":
                    showFeatures();
                    break;

                case "3":
                    System.out.println("Logged out successfully.");
                    return;

                default:
                    System.out.println("Invalid choice!");
            }
        }
    }

    // ================= FILE SELECTION =================

    static void selectPcapFile() {

        System.out.println("\n===== PCAP FILE SELECTION =====");

        System.out.print("Enter folder path: ");
        String folderPath = sc.nextLine().trim();

        File folder = new File(folderPath);

        if (!folder.exists() || !folder.isDirectory()) {
            System.out.println("Invalid folder path!");
            return;
        }

        File[] files = folder.listFiles(
                (dir, name) ->
                        name.toLowerCase().endsWith(".pcap")
        );

        if (files == null || files.length == 0) {
            System.out.println("No PCAP files found in this folder.");
            return;
        }

        System.out.println("\nAvailable PCAP files:");

        for (int i = 0; i < files.length; i++) {
            System.out.println((i + 1) + ". " + files[i].getName());
        }

        System.out.println("0. Cancel");

        System.out.print("\nSelect a file: ");

        try {

            int selected = Integer.parseInt(sc.nextLine());

            if (selected == 0) return;

            if (selected < 1 || selected > files.length) {
                System.out.println("Invalid selection!");
                return;
            }

            File selectedFile = files[selected - 1];

            System.out.println("\nSelected file: "
                    + selectedFile.getName());

            System.out.println("Scanning packets...");

            ScanReport report = analyzer.analyze(
                    selectedFile.getAbsolutePath()
            );

            report.display();

        } catch (NumberFormatException e) {
            System.out.println("Please enter a valid number.");
        }
    }

    // ================= FEATURES =================

    static void showFeatures() {

        System.out.println("\n===== ANALYZER FEATURES =====");

        System.out.println("1. PCAP file reading");
        System.out.println("2. TCP packet analysis");
        System.out.println("3. UDP packet analysis");
        System.out.println("4. TCP SYN scan detection");
        System.out.println("5. UDP scan detection");
        System.out.println("6. UDP flood suspicion");
        System.out.println("7. Repeated TCP SYN detection");
        System.out.println("8. Packet statistics");
    }
}
