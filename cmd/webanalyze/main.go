package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	webanalyze "github.com/YasinMohammed7/webanalyzer-go"
)

var (
	update          bool
	outputMethod    string
	workers         int
	techsFilename   string
	host            string
	hosts           string
	crawlCount      int
	searchSubdomain bool
	silent          bool
	redirect        bool
	browser         bool
	browserWorkers  int
)

func init() {
	flag.StringVar(&outputMethod, "output", "stdout", "output format (stdout|csv|json|jsonfile)")
	flag.BoolVar(&update, "update", false, "update technologies file to current dir")
	flag.StringVar(&techsFilename, "apps", "technologies.json", "technologies definition file")
	flag.IntVar(&workers, "worker", 0, "number of workers (0 = automatic)")
	flag.StringVar(&host, "host", "", "single host to test")
	flag.StringVar(&hosts, "hosts", "", "filename with hosts, one host per line.")
	flag.IntVar(&crawlCount, "crawl", 0, "page limit per root, including the root (0 = root only, -1 = until queue is empty)")
	flag.BoolVar(&searchSubdomain, "search", false, "searches all urls with same base domain (i.e. example.com and sub.example.com)")
	flag.BoolVar(&silent, "silent", false, "avoid printing header")
	flag.BoolVar(&redirect, "redirect", true, "follow http redirects")
	flag.BoolVar(&browser, "browser", true, "enable browser automation")
	flag.IntVar(&browserWorkers, "browser-workers", 0, "maximum concurrent browser tabs (0 = use host worker count)")
}

func main() {
	var (
		file     io.ReadCloser
		err      error
		wa       *webanalyze.WebAnalyzer
		jsonFile *os.File

		outWriter     *csv.Writer
		outJsonWriter *json.Encoder
	)

	flag.Parse()

	if workers < 0 {
		log.Fatal("-worker must be 0 or greater")
	}

	if workers == 0 {

		if browser {
			workers = runtime.NumCPU()
		} else {
			workers = runtime.NumCPU() * 2
		}

	}

	if browserWorkers < 0 {
		log.Fatal("-browser-workers must be 0 or greater")
	}
	if browserWorkers == 0 {
		browserWorkers = workers
	}

	if !update && host == "" && hosts == "" {
		flag.Usage()
		return
	}

	if update {
		err = webanalyze.DownloadFile("categories.json", "technologies.json", "groups.json")
		if err != nil {
			log.Fatalf("error: can not update apps file: %v", err)
		}

		if !silent {
			log.Println("app definition file updated")
		}

		if host == "" && hosts == "" {
			return
		}

	}

	if crawlCount < -1 {
		log.Fatal("-crawl must be -1, 0, or a positive page limit")
	}

	// lookup technologies.json file
	techsFilename, err = lookupFolders(techsFilename)
	if err != nil {
		log.Fatalf("error: can not open apps file %s: %s", techsFilename, err)
	}

	// add header if output mode is csv
	switch outputMethod {
	case "csv":
		outWriter = csv.NewWriter(os.Stdout)
		outWriter.Write([]string{"Host", "Category", "App", "Version"})

		defer outWriter.Flush()

	case "jsonfile":
		file, err := os.Create("results.json")
		if err != nil {
			log.Fatal(err)
		}
		defer file.Close()

		jsonFile = file

		outJsonWriter = json.NewEncoder(jsonFile)
		outJsonWriter.SetIndent("", "  ")
	}

	// check single host or hosts file
	if host != "" {
		file = io.NopCloser(strings.NewReader(host))
	} else {
		file, err = os.Open(hosts)

		if err != nil {
			log.Fatalf("error: can not open host file %s: %s", hosts, err)
		}
	}
	defer file.Close()

	var wg sync.WaitGroup
	var collectorWG sync.WaitGroup
	resultCh := make(chan webanalyze.Result)

	techsFile, err := os.Open(techsFilename)
	if err != nil {
		log.Fatalf("error: can not open apps file %s: %s", techsFilename, err)
	}
	defer techsFile.Close()

	categoriesFile, err := os.Open("categories.json")

	if err != nil {
		log.Fatal(err)
	}

	defer categoriesFile.Close()

	groupsFile, err := os.Open("groups.json")

	if err != nil {
		log.Fatal(err)
	}

	defer groupsFile.Close()

	if wa, err = webanalyze.NewWebAnalyzer(techsFile, categoriesFile, groupsFile, nil); err != nil {
		log.Fatalf("initialization failed: %v", err)
	}

	if browser {
		wa.SetBrowserWorkers(browserWorkers)

		if err := wa.EnableBrowser(); err != nil {
			log.Fatalf("failed to initialize browser: %v", err)
		}
		defer wa.CloseBrowser()
	}

	if !silent {
		printHeader()
	}

	appsInfo, err := os.Stat(techsFilename)
	if err != nil {
		log.Fatalf("cannot stat %v: %v", techsFilename, err)
	}

	if appsInfo.ModTime().Before(time.Now().Add(24 * time.Hour * 7 * -1)) {
		log.Printf("warning: %v is older than a week", techsFilename)
	}

	var discoverer *webanalyze.SubdomainDiscoverer

	if searchSubdomain {
		discoverer, err = webanalyze.NewSubdomainDiscoverer()
		if err != nil {
			log.Fatalf("initialize subdomain discovery: %v", err)
		}
	}

	start := time.Now()

	technologyCount := make(map[string]int)
	finalUrlCount := make(map[string]int)

	collectorWG.Go(func() {
		for result := range resultCh {

			output(result, wa, outWriter, outJsonWriter)

			// deduplicate inside this result first
			seen := make(map[string]struct{})

			for _, tech := range result.Technologies {
				seen[tech.AppName] = struct{}{}
			}

			for name := range seen {
				technologyCount[name]++
			}

			finalUrlCount[result.FinalURL]++
		}
	})

	var roots []string
	seen := make(map[string]struct{})

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		root := strings.TrimSpace(scanner.Text())

		if root == "" {
			continue
		}

		if _, exists := seen[root]; exists {
			continue
		}

		seen[root] = struct{}{}

		roots = append(roots, root)

	}

	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}

	hostJobs := make(chan *webanalyze.Job, len(roots))

	for _, root := range roots {
		hostJobs <- webanalyze.NewOnlineJob(root, "", nil, crawlCount, false, redirect)
	}

	if browser {
		wg.Go(func() {
			wa.ScanHosts(hostJobs, resultCh, workers, browserWorkers, crawlCount)
		})
	} else {
		for range workers {
			wg.Go(func() {
				for job := range hostJobs {
					if job.Crawl != 0 {
						for _, result := range wa.Crawl(job) {
							resultCh <- result
						}
					} else {
						result, _ := wa.Process(job)
						resultCh <- result
					}
				}
			})
		}
	}

	var discovered []string

	if discoverer != nil && len(roots) == 1 {
		root := roots[0]
		started := time.Now()

		names, err := discoverer.Discover(context.Background(), root)
		log.Printf("[SUBDOMAIN DISCOVERY] Root: %s | Found: %d | Time: %s",
			root, len(names), time.Since(started).Round(time.Millisecond))

		if err != nil {
			log.Printf("subdomain discovery for %s: %v", root, err)
		}

		discovered = names
	} else if discoverer != nil {
		ctx, cancel := context.WithCancel(context.Background())
		reader, writer := io.Pipe()

		var discoverWG sync.WaitGroup
		discoverWG.Go(func() {
			err := discoverer.DiscoverMany(ctx, roots, writer)
			writer.CloseWithError(err)
		})

		scanner := bufio.NewScanner(reader)

		for scanner.Scan() {
			name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(scanner.Text())), ".")
			if name == "" || strings.Contains(name, "*") {
				continue
			}
			if _, exists := seen[name]; exists {
				continue
			}
			seen[name] = struct{}{}

			job := webanalyze.NewOnlineJob(name, "", nil, crawlCount, false, redirect)
			job.Discovered = true
			hostJobs <- job
		}

		scanErr := scanner.Err()
		reader.Close()
		cancel()
		discoverWG.Wait()

		if scanErr != nil {
			log.Printf("subdomain discovery: %v", scanErr)
		}
	}

	for _, name := range webanalyze.PrioritizeDiscovered(discovered, seen) {
		job := webanalyze.NewOnlineJob(name, "", nil, crawlCount, false, redirect)
		job.Discovered = true
		hostJobs <- job
	}

	close(hostJobs)
	wg.Wait()
	close(resultCh)
	collectorWG.Wait()

	elapsed := time.Since(start)

	logFile, err := os.OpenFile(
		"results.txt",
		os.O_APPEND|os.O_CREATE|os.O_WRONLY,
		0644,
	)
	if err != nil {
		log.Fatalf("cannot open results.txt: %v", err)
	}
	defer logFile.Close()

	fmt.Fprintf(logFile, "Date: %s\n\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(logFile, "Total execution time: %s\n\n", elapsed)
	fmt.Fprintf(logFile, "Total unique technologies: %d\n", len(technologyCount))
	fmt.Fprintf(logFile, "Total unique final URLs: %d\n\n", len(finalUrlCount))

	for name, count := range technologyCount {
		fmt.Fprintf(logFile, "%s: %d\n", name, count)
	}

	for url, count := range finalUrlCount {
		fmt.Fprintf(logFile, "%s: %d\n", url, count)
	}

	fmt.Fprintln(logFile, strings.Repeat("-", 50))

}

func output(result webanalyze.Result, wa *webanalyze.WebAnalyzer, outWriter *csv.Writer, outJsonWriter *json.Encoder) {
	if result.Error != nil {
		fmt.Fprintf(os.Stderr, "%v error: %v\n", result.Host, result.Error)
		return
	}

	switch outputMethod {
	case "stdout":
		fmt.Printf("%v (%.1fs):\n", result.Host, result.Seconds)
		for _, a := range result.Technologies {

			var categories []string

			for _, cid := range a.App.Cats {
				categories = append(categories, wa.CategoryById(cid))
			}

			fmt.Printf("    %v, %v (%v)\n", a.AppName, a.Version, strings.Join(categories, ", "))
		}
		if len(result.Technologies) <= 0 {
			fmt.Printf("    <no results>\n")
		}

	case "csv":
		for _, m := range result.Technologies {
			outWriter.Write(
				[]string{
					result.Host,
					m.AppName,
					m.Version,
				},
			)
		}
		outWriter.Flush()
	case "json":

		b, err := json.Marshal(result)
		if err != nil {
			log.Printf("cannot marshal output: %v\n", err)
		}

		b = append(b, ',', '\n')

		os.Stdout.Write(b)
	case "jsonfile":

		if err := outJsonWriter.Encode(&result); err != nil {
			log.Println(err)
		}

	}
}

func printHeader() {
	printOption("webanalyze", "v"+webanalyze.VERSION)
	printOption("workers", workers)
	printOption("technologies", techsFilename)
	printOption("crawl count", crawlCount)
	printOption("search subdomains", searchSubdomain)
	printOption("follow redirects", redirect)
	printOption("browser", browser)
	printOption("browser workers", browserWorkers)
	fmt.Printf("\n")
}

func printOption(name string, value any) {
	fmt.Fprintf(os.Stderr, " :: %-17s : %v\n", name, value)
}

func lookupFolders(filename string) (string, error) {
	if filepath.IsAbs(filename) {
		return filename, nil
	}

	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	executableDir := filepath.Dir(executable)

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	folders := []string{"./", executableDir, home}

	for _, folder := range folders {
		path := filepath.Join(folder, filename)

		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}

	return "", errors.New("could not find the technologies file: " + filename)
}
